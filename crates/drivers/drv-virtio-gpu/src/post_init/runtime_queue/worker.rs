//! Per-device runtime owner: the admission API every producer enters, and
//! one worker per queue that submits admitted commands and retires answered
//! ones. IRQ callbacks only defer a wake to process context.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};

use sched::live::workqueue::StaticWork;

use sync::{MutexGate as RuntimeQueueLockClass, Spinlock, TaskList as DriverLockClass};

use super::cmd::RuntimeCmd;
use super::engine::{Engine, Orphans, QueueKind, Transport};
use super::layout::{CTRL_SLOT_BYTES, CURSOR_SLOT_BYTES};
use super::ring::{CommandRing, Pending, COMMAND_CAPACITY};
use super::slots::Slots;
use super::admission::{admit_waiting, Admission};
use super::works::works_for;
use super::{ctx_lock, present};
use crate::post_init::limits::{CTRL_INFLIGHT, CURSOR_INFLIGHT};

pub(super) struct RuntimeQueue {
    pub(super) state: Spinlock<CommandRing, RuntimeQueueLockClass>,
    /// In-flight state; taken by the one running worker for its burst.
    engine: Spinlock<Option<Engine>, RuntimeQueueLockClass>,
    /// The worker sleeps here for an answer, an admission, or cancel.
    wait: sched::live::WaitList,
    /// Process-context admitters parked on a full ring.
    space: sched::live::WaitList,
    /// This queue's worker and IRQ-completion items; scheduling never fails.
    work: &'static StaticWork,
    done: &'static StaticWork,
}

impl RuntimeQueue {
    const fn new(kind: QueueKind, work: &'static StaticWork, done: &'static StaticWork) -> Self {
        Self {
            state: Spinlock::new(CommandRing::new()),
            engine: Spinlock::new(Some(Engine::new(kind))),
            wait: sched::live::WaitList::new(),
            space: sched::live::WaitList::new(),
            work,
            done,
        }
    }

    /// Give admitted work a worker: start one, or report that the running
    /// one needs a wake. Never fails, so nothing admitted is ever withdrawn.
    /// # C: O(1)
    fn schedule(state: &mut CommandRing, work: &'static StaticWork) -> bool {
        if state.running { return true; }
        state.running = true;
        work.schedule();
        false
    }

    /// Admit `cmds` and get them a worker, or admit nothing. Called under the
    /// state lock, which decides fullness: `Ok(wake)` is admitted and the
    /// caller wakes `wait` on `Ok(true)` after dropping it.
    fn enqueue_locked(&self, state: &mut CommandRing, kind: QueueKind, cmds: &[RuntimeCmd]) -> Result<bool, Admission> {
        if cmds.iter().any(|cmd| cmd.ctrl() != matches!(kind, QueueKind::Ctrl)) { return Err(Admission::Refused); }
        if !state.push_if_space(cmds) { return Err(Admission::Full); }
        Ok(Self::schedule(state, self.work))
    }

    fn admitted(&self, kick: Result<bool, Admission>) -> Admission {
        if kick == Ok(true) { self.wait.wake_all(); }
        kick.map_or_else(|a| a, |_| Admission::Queued)
    }

    fn admit(&self, kind: QueueKind, cmds: &[RuntimeCmd]) -> Admission {
        let kick = self.enqueue_locked(&mut self.state.lock_bh::<super::CtxBh>(), kind, cmds);
        self.admitted(kick)
    }

    fn enqueue(&self, kind: QueueKind, cmds: &[RuntimeCmd]) -> bool {
        self.admit(kind, cmds) == Admission::Queued
    }

    /// Softirq half of CTRLQ admission.  The process half above excludes this
    /// softirq with `lock_bh`; the softirq itself takes the same short lock
    /// bare, exactly as the queue-lock contract requires.
    fn enqueue_from_softirq(&self, kind: QueueKind, cmds: &[RuntimeCmd]) -> bool {
        let kick = self.enqueue_locked(&mut self.state.lock(), kind, cmds);
        self.admitted(kick) == Admission::Queued
    }

    fn enqueue_present(&self, res_id: u32,
        w: u32, h: u32, rect: present::Rect, upload: bool) -> bool {
        let mut state = self.state.lock_bh::<super::CtxBh>();
        let (cmds, n, bound) = state.present_plan(res_id, w, h, rect, upload);
        if n == 0 { return true; }
        let kick = self.enqueue_locked(&mut state, QueueKind::Ctrl, &cmds[..n]);
        if kick.is_ok() { if let Some(bound) = bound { state.bound = Some(bound); } }
        #[cfg(feature = "debug-present-lat")]
        let depth = state.len();
        drop(state);
        #[cfg(feature = "debug-present-lat")]
        klog::latwin::emit(b"PQ", b"", res_id as u64, depth as u64);
        self.admitted(kick) == Admission::Queued
    }

    /// Never refused for capacity and never sleeps: an object's last
    /// reference may drop under its caller's locks. # C: O(cmds)
    fn enqueue_release(&self, cmds: &[RuntimeCmd],
        pages: Option<drm::dumb::GuestPages>) {
        let mut state = self.state.lock_bh::<super::CtxBh>();
        state.push_release(cmds, pages);
        let wake = Self::schedule(&mut state, self.work);
        drop(state);
        if wake { self.wait.wake_all(); }
    }

    fn has_space(&self, count: usize) -> bool { self.state.lock_bh::<super::CtxBh>().can_push(count) }

    fn has_pending(&self) -> bool { !self.state.lock_bh::<super::CtxBh>().is_empty() }

    fn running(&self) -> bool { self.state.lock_bh::<super::CtxBh>().running }

    fn pop(&self) -> Option<Pending> { self.state.lock_bh::<super::CtxBh>().pop() }

    fn unpop(&self, entry: Pending) { self.state.lock_bh::<super::CtxBh>().unpop(entry) }

    /// Fail everything admitted; release pages are orphaned. Leaves the
    /// worker flag to the caller.
    fn clear(&self, orphans: &mut Orphans) {
        self.state.lock_bh::<super::CtxBh>().clear(|pages| orphans.pages.push(pages));
        self.space.wake_all();
    }

    /// Device answer: defer the worker's wake to process context; repeated
    /// interrupts coalesce while the completion item is pending. # Ctx: hard IRQ
    fn irq(&self) { self.done.schedule(); }

    fn complete_irq_work(&self) { self.wait.wake_all(); }
}

pub(super) struct RuntimeEvents {
    key: virtio::VirtioChildDeviceKey,
    ctrl: RuntimeQueue,
    cursor: RuntimeQueue,
    cancelled: AtomicBool,
    idle_wait: sched::live::WaitList,
    /// DMA memory held past a stop until the device reset proves it unreachable.
    orphans: Spinlock<Orphans, DriverLockClass>,
}

impl RuntimeEvents {
    fn idle(&self) -> bool { !self.ctrl.running() && !self.cursor.running() }
    fn queue(&self, kind: QueueKind) -> &RuntimeQueue {
        match kind { QueueKind::Ctrl => &self.ctrl, QueueKind::Cursor => &self.cursor }
    }
    fn cancelled(&self) -> bool { self.cancelled.load(Ordering::Acquire) }
}

static RUNTIME: Spinlock<Vec<Arc<RuntimeEvents>>, DriverLockClass> = Spinlock::new(Vec::new());

#[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
type RuntimeIrq = hal_x86_64::X86IrqGate;
#[cfg(all(target_os = "oxide-kernel", target_arch = "aarch64"))]
type RuntimeIrq = hal_aarch64::ArmIrqGate;
#[cfg(not(target_os = "oxide-kernel"))]
type RuntimeIrq = sync::NoopIrq;

fn find(key: virtio::VirtioChildDeviceKey) -> Option<Arc<RuntimeEvents>> {
    RUNTIME.lock_irqsave::<RuntimeIrq>().iter().find(|entry| entry.key == key).cloned()
}

pub(in crate::post_init) fn install(key: virtio::VirtioChildDeviceKey) -> bool {
    let mut entries = RUNTIME.lock_irqsave::<RuntimeIrq>();
    if entries.iter().any(|entry| entry.key == key) { return false; }
    let works = works_for(key, [ctrl_work, cursor_work, ctrl_completion_work, cursor_completion_work]);
    entries.push(Arc::new(RuntimeEvents {
        key,
        ctrl: RuntimeQueue::new(QueueKind::Ctrl, &works.ctrl, &works.ctrl_done),
        cursor: RuntimeQueue::new(QueueKind::Cursor, &works.cursor, &works.cursor_done),
        cancelled: AtomicBool::new(false),
        idle_wait: sched::live::WaitList::new(),
        orphans: Spinlock::new(Orphans { pages: Vec::new(), runs: Vec::new(), slots: Vec::new() }),
    }));
    true
}

/// Stop both workers and fail every admitted and in-flight command. The
/// owner stays registered, holding the DMA memory the device may still
/// reach, until `finish`. # Sleeps: y
pub(in crate::post_init) fn cancel(key: virtio::VirtioChildDeviceKey) {
    let Some(events) = find(key) else { return };
    events.cancelled.store(true, Ordering::Release);
    events.ctrl.wait.wake_all();
    events.cursor.wait.wake_all();
    events.ctrl.space.wake_all();
    // SAFETY: removal is process context; every worker observes cancelled and
    // returns its owned virtqueue before it marks itself idle.
    unsafe {
        let _ = sched::live::wait_event_uninterruptible(&events.idle_wait, || events.idle());
    }
}

/// Retire a cancelled owner after the device reset: its retained DMA memory
/// returns only when `reset_confirmed`. # Sleeps: n # C: O(retained)
pub(in crate::post_init) fn finish(key: virtio::VirtioChildDeviceKey, reset_confirmed: bool) {
    let Some(events) = find(key) else { return };
    let mut orphans = core::mem::take(&mut *events.orphans.lock());
    for kind in [QueueKind::Ctrl, QueueKind::Cursor] {
        let queue = events.queue(kind);
        queue.clear(&mut orphans);
        let engine = queue.engine.lock().take();
        if let Some(mut engine) = engine { engine.abandon(&mut orphans); }
    }
    RUNTIME.lock_irqsave::<RuntimeIrq>().retain(|entry| !Arc::ptr_eq(entry, &events));
    orphans.release(reset_confirmed);
}

pub(in crate::post_init) fn enqueue_ctrl(key: virtio::VirtioChildDeviceKey, cmds: &[RuntimeCmd]) -> bool {
    let Some(events) = find(key) else { return false };
    if events.cancelled() { return false; }
    events.ctrl.enqueue(QueueKind::Ctrl, cmds)
}

/// Process-context CTRLQ admission that parks while the ring is full, the
/// way a virtqueue producer waits for free descriptors. False only when the
/// device is cancelled or the batch can never fit. # Sleeps: y # C: O(1)
pub(in crate::post_init) fn enqueue_ctrl_wait(key: virtio::VirtioChildDeviceKey, cmds: &[RuntimeCmd]) -> bool {
    let Some(events) = find(key) else { return false };
    if cmds.is_empty() || cmds.len() > COMMAND_CAPACITY { return false; }
    admit_waiting(|| events.cancelled(), || events.ctrl.admit(QueueKind::Ctrl, cmds), || {
        // SAFETY: ioctl/process context with no driver lock held; the worker
        // and `cancel` wake `space` after every state change it waits on.
        unsafe {
            let _ = sched::live::wait_event_uninterruptible(&events.ctrl.space, || {
                events.cancelled() || events.ctrl.has_space(cmds.len())
            });
        }
    })
}

/// CTRLQ admission from the `FbconFlush` softirq. # C: O(1)
pub(in crate::post_init) fn enqueue_ctrl_from_softirq(key: virtio::VirtioChildDeviceKey, cmds: &[RuntimeCmd]) -> bool {
    let Some(events) = find(key) else { return false };
    if events.cancelled() { return false; }
    events.ctrl.enqueue_from_softirq(QueueKind::Ctrl, cmds)
}

pub(in crate::post_init) fn enqueue_cursor(key: virtio::VirtioChildDeviceKey, cmds: &[RuntimeCmd]) -> bool {
    let Some(events) = find(key) else { return false };
    if events.cancelled() { return false; }
    events.cursor.enqueue(QueueKind::Cursor, cmds)
}

pub(in crate::post_init) fn enqueue_present(key: virtio::VirtioChildDeviceKey, res_id: u32,
    w: u32, h: u32, rect: present::Rect, upload: bool) -> bool {
    let Some(events) = find(key) else { return false };
    if events.cancelled() { return false; }
    events.ctrl.enqueue_present(res_id, w, h, rect, upload)
}

/// Release a host object (`cmds`: its UNREF, after any unmap) and the guest
/// `pages` it was backed by. The pages return once the device answered every
/// command admitted before them; a stopped device keeps them until its reset
/// is confirmed; with no runtime owner the device is gone and they return
/// now. True when the commands were admitted. # Sleeps: n # C: O(cmds)
pub(in crate::post_init) fn enqueue_release(key: virtio::VirtioChildDeviceKey, cmds: &[RuntimeCmd],
    pages: Option<drm::dumb::GuestPages>) -> bool {
    let Some(events) = find(key) else { drop(pages); return false };
    if events.cancelled() {
        events.orphans.lock().pages.extend(pages);
        return false;
    }
    events.ctrl.enqueue_release(cmds, pages);
    true
}

pub(in crate::post_init) fn ctrlq_irq(key: virtio::VirtioChildDeviceKey) {
    if let Some(events) = find(key) { events.ctrl.irq(); }
}

pub(in crate::post_init) fn cursorq_irq(key: virtio::VirtioChildDeviceKey) {
    if let Some(events) = find(key) { events.cursor.irq(); }
}

fn ctrl_completion_work(raw_key: usize) { complete_irq_work(raw_key, QueueKind::Ctrl); }
fn cursor_completion_work(raw_key: usize) { complete_irq_work(raw_key, QueueKind::Cursor); }

fn complete_irq_work(raw_key: usize, kind: QueueKind) {
    let key = virtio::VirtioChildDeviceKey::from_raw(raw_key as u32);
    if let Some(events) = find(key) { events.queue(kind).complete_irq_work(); }
}

fn ctrl_work(raw_key: usize) { run_queue(raw_key, QueueKind::Ctrl); }
fn cursor_work(raw_key: usize) { run_queue(raw_key, QueueKind::Cursor); }

/// How a worker burst ended.
enum Burst { Idle, Cancelled, Broken }

fn run_queue(raw_key: usize, kind: QueueKind) {
    let key = virtio::VirtioChildDeviceKey::from_raw(raw_key as u32);
    let Some(events) = find(key) else { return };
    let queue = events.queue(kind);
    loop {
        let burst = if events.cancelled() { Burst::Cancelled } else { burst(&events, key, kind) };
        match burst {
            Burst::Idle => {
                let mut state = queue.state.lock_bh::<super::CtxBh>();
                if !state.is_empty() { continue; }
                state.running = false;
                drop(state);
                events.idle_wait.wake_all();
                return;
            }
            Burst::Cancelled | Burst::Broken => {
                let mut orphans = Orphans::default();
                queue.clear(&mut orphans);
                // Taken out: aborting signals fences, never under the engine lock.
                let engine = queue.engine.lock().take();
                if let Some(mut engine) = engine {
                    engine.abandon(&mut orphans);
                    *queue.engine.lock() = Some(engine);
                }
                let mut held = events.orphans.lock();
                held.pages.extend(orphans.pages);
                held.runs.extend(orphans.runs);
                held.slots.extend(orphans.slots);
                drop(held);
                queue.state.lock_bh::<super::CtxBh>().running = false;
                events.idle_wait.wake_all();
                return;
            }
        }
    }
}

/// Own the virtqueue and the engine until nothing is pending or in flight.
/// # Sleeps: y
fn burst(events: &RuntimeEvents, key: virtio::VirtioChildDeviceKey, kind: QueueKind) -> Burst {
    let queue = events.queue(kind);
    let Some(mut owner) = take_queue(key, kind) else { return Burst::Cancelled };
    let Some(mut engine) = queue.engine.lock().take() else {
        put_queue(key, kind, owner);
        return Burst::Cancelled;
    };
    if engine.slots.is_none() {
        let (bytes, count) = match kind {
            QueueKind::Ctrl => (CTRL_SLOT_BYTES, CTRL_INFLIGHT),
            QueueKind::Cursor => (CURSOR_SLOT_BYTES, CURSOR_INFLIGHT),
        };
        if let Some(slots) = Slots::alloc(owner.dma_env.0, owner.dma_env.1, bytes, count) { engine.set_slots(slots); }
    }
    let result = loop {
        // A full or stopped cursor queue drops the update, as a refused
        // admission does for any producer.
        let cursor = |cmd: RuntimeCmd| { let _ = enqueue_cursor(key, &[cmd]); };
        if engine.pass(&mut owner.queue, owner.dma_env, || queue.pop(), |e| queue.unpop(e), cursor) == Err(Transport) {
            break Burst::Broken;
        }
        queue.space.wake_all();
        if events.cancelled() { break Burst::Cancelled; }
        if engine.idle() && !queue.has_pending() { break Burst::Idle; }
        let vq = &owner.queue;
        // SAFETY: worker process context; no lock is held across the sleep.
        // The IRQ completion work, every admission and `cancel` wake `wait`
        // after the state this predicate rechecks.
        unsafe {
            let _ = sched::live::wait_event_uninterruptible(&queue.wait, || {
                events.cancelled() || vq.has_used() || (engine.has_free_slot() && queue.has_pending())
            });
        }
    };
    *queue.engine.lock() = Some(engine);
    put_queue(key, kind, owner);
    if matches!(result, Burst::Broken) { mark_quiesced(key); }
    result
}

struct TakenQueue {
    queue: virtio::VirtioSplitQueue,
    /// Kernel direct-map base and requester DMA is mapped for.
    dma_env: (u64, pci::Bdf),
}

fn take_queue(key: virtio::VirtioChildDeviceKey, kind: QueueKind) -> Option<TakenQueue> {
    let mut ctxs = ctx_lock();
    let ctx = ctxs.iter_mut().find(|ctx| ctx.device_key == key)?;
    if ctx.quiesced { return None; }
    let queue = match kind { QueueKind::Ctrl => ctx.ctrlq.take(), QueueKind::Cursor => ctx.cursorq.take() }?;
    Some(TakenQueue { queue, dma_env: (ctx.hhdm, ctx.bdf) })
}

fn put_queue(key: virtio::VirtioChildDeviceKey, kind: QueueKind, owner: TakenQueue) {
    let mut ctxs = ctx_lock();
    let Some(ctx) = ctxs.iter_mut().find(|ctx| ctx.device_key == key) else { return };
    match kind {
        QueueKind::Ctrl if ctx.ctrlq.is_none() => ctx.ctrlq = Some(owner.queue),
        QueueKind::Cursor if ctx.cursorq.is_none() => ctx.cursorq = Some(owner.queue),
        _ => {}
    }
}

fn mark_quiesced(key: virtio::VirtioChildDeviceKey) {
    if let Some(ctx) = ctx_lock().iter_mut().find(|ctx| ctx.device_key == key) { ctx.quiesced = true; }
}
