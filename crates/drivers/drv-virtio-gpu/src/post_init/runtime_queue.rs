//! Runtime queue ownership: IRQ callbacks defer, workers retire commands.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};

use sync::{MutexGate as RuntimeQueueLockClass, Spinlock, TaskList as DriverLockClass};

use super::{ctx_lock, damage, present};

#[path = "runtime_queue/admission.rs"]
mod admission;
use admission::{admit_waiting, Admission};

const COMMAND_CAPACITY: usize = 64;

/// Completion fence a SUBMIT_3D carries. Equality is object identity.
#[derive(Clone)]
pub(super) struct SubmitFence(pub(super) drm::VirtgpuFence);
impl PartialEq for SubmitFence {
    fn eq(&self, other: &Self) -> bool { Arc::ptr_eq(&self.0.fence, &other.0.fence) }
}
impl Eq for SubmitFence {}
impl core::fmt::Debug for SubmitFence {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SubmitFence(ctx={} seqno={})", self.0.fence.context(), self.0.fence.seqno())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum RuntimeCmd {
    ContextCreate { context_id: u32, context_init: u32, nlen: u32, name: [u8; 64] },
    ContextDestroy { context_id: u32 },
    ContextResource { context_id: u32, resource_id: u32, attach: bool },
    /// The stream travels as a second, device-readable descriptor; a fence
    /// is ordered on the device timeline at admission and signaled by the
    /// device's answer.
    Submit3d { context_id: u32, ring_idx: u32, payload: Arc<Vec<u8>>, fence: Option<SubmitFence> },
    Create2d { res_id: u32, fmt: u32, w: u32, h: u32, fence: Option<SubmitFence> },
    /// Fenced like a submission: the fence completes when the device
    /// answered the create.
    Create3d { res_id: u32, params: drm::VirtgpuResourceParams, fence: Option<SubmitFence> },
    /// Fenced 3D transfer in the submitting file's context.
    Transfer3d { res_id: u32, transfer: drm::VirtgpuTransfer, fence: Option<SubmitFence> },
    CreateBlob { ctx_id: u32, res_id: u32, blob_mem: u32, blob_flags: u32, blob_id: u64,
        bytes: u64, entry: Option<(u64, u32)> },
    MapBlob { res_id: u32, offset: u64, reply: super::vram::MapReplyRef },
    UnmapBlob { res_id: u32 },
    AttachBacking { res_id: u32, dma: u64, bytes: u32 },
    DetachBacking { res_id: u32 },
    Unref { res_id: u32 },
    Transfer { res_id: u32, x: u32, y: u32, w: u32, h: u32, off: u64 },
    SetScanout { res_id: u32, w: u32, h: u32 },
    Flush { res_id: u32, x: u32, y: u32, w: u32, h: u32 },
    QueueCursorUpdate { res_id: u32, w: u32, h: u32, x: i32, y: i32, hot_x: i32, hot_y: i32 },
    UpdateCursor { res_id: u32, w: u32, h: u32, x: i32, y: i32, hot_x: i32, hot_y: i32 },
    MoveCursor { x: i32, y: i32 },
}

impl RuntimeCmd {
    fn ctrl(&self) -> bool {
        !matches!(self, Self::UpdateCursor { .. } | Self::MoveCursor { .. })
    }

    fn encode_ctrl(&self, buf: &mut [u8]) -> usize {
        match self.clone() {
            Self::ContextCreate { context_id, context_init, nlen, name } =>
                crate::encode_ctx_create(buf, context_id, context_init, &name[..(nlen as usize).min(64)]),
            Self::ContextDestroy { context_id } =>
                crate::encode_ctx_destroy(buf, context_id),
            Self::ContextResource { context_id, resource_id, attach } =>
                crate::encode_ctx_resource(buf, context_id, resource_id, attach),
            Self::Submit3d { context_id, ring_idx, payload, fence } =>
                crate::encode_submit_3d(buf, context_id, payload.len() as u32, fence.map(|f| crate::SubmitFenceInfo {
                    fence_id: f.0.fence.seqno(), ring_idx: f.0.ring_info.then_some(ring_idx as u8) })),
            Self::Create2d { res_id, fmt, w, h, fence } => {
                let n = crate::encode_resource_create_2d(buf, res_id, fmt, w, h);
                crate::set_fence(buf, fence.map(|f| crate::SubmitFenceInfo { fence_id: f.0.fence.seqno(), ring_idx: None }));
                n
            }
            Self::Create3d { res_id, params: p, fence } => {
                let n = crate::encode_resource_create_3d(buf, res_id, p.target, p.format, p.bind, p.width, p.height,
                    p.depth, p.array_size, p.last_level, p.nr_samples, p.flags);
                crate::set_fence(buf, fence.map(|f| crate::SubmitFenceInfo { fence_id: f.0.fence.seqno(), ring_idx: None }));
                n
            }
            Self::Transfer3d { res_id, transfer: t, fence } => {
                let b = t.bx;
                let n = crate::encode_transfer_3d(buf, t.to_host, t.ctx_id, res_id, [b.x, b.y, b.z, b.w, b.h, b.d],
                    t.offset, t.level, t.stride, t.layer_stride);
                crate::set_fence(buf, fence.map(|f| crate::SubmitFenceInfo { fence_id: f.0.fence.seqno(), ring_idx: None }));
                n
            }
            Self::CreateBlob { ctx_id, res_id, blob_mem, blob_flags, blob_id, bytes, entry } =>
                crate::encode_resource_create_blob(buf, ctx_id, res_id, blob_mem, blob_flags, blob_id, bytes, entry),
            Self::MapBlob { res_id, offset, .. } => crate::encode_resource_map_blob(buf, res_id, offset),
            Self::UnmapBlob { res_id } => crate::encode_resource_unmap_blob(buf, res_id),
            Self::AttachBacking { res_id, dma, bytes } => crate::encode_resource_attach_backing_one(buf, res_id, dma, bytes),
            Self::DetachBacking { res_id } => crate::encode_resource_detach_backing(buf, res_id),
            Self::Unref { res_id } => crate::encode_resource_unref(buf, res_id),
            Self::Transfer { res_id, x, y, w, h, off } => crate::encode_transfer_to_host_2d(buf, res_id, x, y, w, h, off),
            Self::SetScanout { res_id, w, h } => crate::encode_set_scanout(buf, 0, res_id, 0, 0, w, h),
            Self::Flush { res_id, x, y, w, h } => crate::encode_resource_flush(buf, res_id, x, y, w, h),
            Self::QueueCursorUpdate { .. } | Self::UpdateCursor { .. } | Self::MoveCursor { .. } => 0,
        }
    }

    fn encode_cursor(&self, buf: &mut [u8]) -> usize {
        match self.clone() {
            Self::UpdateCursor { res_id, w, h, x, y, hot_x, hot_y } =>
                crate::encode_update_cursor(buf, res_id, w, h, x, y, hot_x, hot_y),
            Self::MoveCursor { x, y } => crate::encode_move_cursor(buf, x, y),
            _ => 0,
        }
    }

    /// Device-readable payload that follows the command header.
    fn data(&self) -> &[u8] {
        match self { Self::Submit3d { payload, .. } => payload.as_slice(), _ => &[] }
    }

    /// Bytes the device writes back for this command.
    fn resp_len(&self) -> usize {
        match self { Self::MapBlob { .. } => crate::MAP_INFO_RESP_LEN, _ => NODATA_RESP_LEN }
    }

    /// Deliver the device's reply to a waiting owner. Error replies are
    /// reported and retired like any other: a refused command fails only its
    /// own object, never the device. # C: O(1)
    /// Completion fence the command carries.
    fn fence(&self) -> Option<&SubmitFence> {
        match self {
            Self::Submit3d { fence, .. } | Self::Create2d { fence, .. } | Self::Create3d { fence, .. }
            | Self::Transfer3d { fence, .. } => fence.as_ref(),
            _ => None,
        }
    }

    fn retire(&self, response: &[u8]) {
        // The answer to a fenced command is the fence's completion.
        if let Some(f) = self.fence() { f.0.fence.signal(); }
        if let Self::MapBlob { reply, .. } = self {
            reply.0.complete(crate::parse_map_info(response).ok());
            return;
        }
        if crate::parse_nodata_resp(response).is_err() {
            klog::write_raw(b"[virtio-gpu] command ");
            klog::write_hex_u64(crate::read_u32_le(response, 0) as u64);
            klog::write_raw(b" refused\n");
        }
    }

    /// A command dropped unsubmitted (cancel/quiesce) fails its waiter; a
    /// fence completes in error, as the device that would answer is gone.
    fn abort(&self) {
        if let Self::MapBlob { reply, .. } = self { reply.0.complete(None); }
        if let Some(f) = self.fence() {
            f.0.fence.set_error(-(syscall::errno::Errno::Enodev.as_i32()));
            f.0.fence.signal();
        }
    }

    fn after_ctrl(&self) -> Option<Self> {
        match self.clone() {
            Self::QueueCursorUpdate { res_id, w, h, x, y, hot_x, hot_y } =>
                Some(Self::UpdateCursor { res_id, w, h, x, y, hot_x, hot_y }),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
enum QueueKind { Ctrl, Cursor }

struct CommandRing {
    cmds: [Option<RuntimeCmd>; COMMAND_CAPACITY],
    head: usize,
    len: usize,
    running: bool,
    bound: Option<present::Binding>,
    /// Last fence id issued (`fence_drv.current_fence_id`).
    fence_seq: u64,
}

impl CommandRing {
    const fn new() -> Self {
        Self { cmds: [const { None }; COMMAND_CAPACITY], head: 0, len: 0, running: false, bound: None, fence_seq: 0 }
    }

    fn can_push(&self, count: usize) -> bool {
        count != 0 && count <= COMMAND_CAPACITY.saturating_sub(self.len)
    }

    fn push(&mut self, cmds: &[RuntimeCmd]) {
        for cmd in cmds {
            let tail = (self.head + self.len) % COMMAND_CAPACITY;
            self.cmds[tail] = Some(cmd.clone());
            self.len += 1;
        }
    }

    /// Admit an entire command sequence or leave the FIFO untouched. Fences
    /// take their ids here, in queue order, so ids on one timeline grow in
    /// the order the device answers them.
    fn push_if_space(&mut self, cmds: &[RuntimeCmd]) -> bool {
        if !self.can_push(cmds.len()) { return false; }
        for f in cmds.iter().filter_map(RuntimeCmd::fence) {
            self.fence_seq += 1;
            f.0.fence.emit(self.fence_seq);
        }
        self.push(cmds);
        true
    }

    fn pop(&mut self) -> Option<RuntimeCmd> {
        if self.len == 0 { return None; }
        let cmd = self.cmds[self.head].take();
        self.head = (self.head + 1) % COMMAND_CAPACITY;
        self.len -= 1;
        cmd
    }

    fn clear(&mut self) {
        while let Some(cmd) = self.pop() { cmd.abort(); }
    }

    fn present_plan(&self, res_id: u32, w: u32, h: u32,
        rect: present::Rect, upload: bool) -> ([RuntimeCmd; present::MAX_STEPS], usize, Option<present::Binding>) {
        let next = present::Binding { res_id, w, h };
        let (steps, n) = present::plan(self.bound, next, rect, damage::BYTES_PER_PIXEL as u32, upload);
        let mut cmds = core::array::from_fn(|_| RuntimeCmd::Unref { res_id: 0 });
        for (out, step) in cmds.iter_mut().zip(steps.iter()).take(n) {
            *out = match *step {
                present::Step::Transfer { rect, offset } =>
                    RuntimeCmd::Transfer { res_id, x: rect.x, y: rect.y, w: rect.w, h: rect.h, off: offset },
                present::Step::SetScanout => RuntimeCmd::SetScanout { res_id, w, h },
                present::Step::Flush { rect } =>
                    RuntimeCmd::Flush { res_id, x: rect.x, y: rect.y, w: rect.w, h: rect.h },
            };
        }
        let bound = steps.iter().take(n).any(|step| matches!(step, present::Step::SetScanout))
            .then_some(next);
        (cmds, n, bound)
    }
}

struct RuntimeQueue {
    state: Spinlock<CommandRing, RuntimeQueueLockClass>,
    wait: sched::live::WaitList,
    /// Process-context admitters parked on a full ring.
    space: sched::live::WaitList,
    completion_queued: AtomicBool,
}

/// Response descriptor length for a command whose reply is a bare header.
const NODATA_RESP_LEN: usize = 24;

impl RuntimeQueue {
    const fn new() -> Self {
        Self {
            state: Spinlock::new(CommandRing::new()),
            wait: sched::live::WaitList::new(),
            space: sched::live::WaitList::new(),
            completion_queued: AtomicBool::new(false),
        }
    }

    fn schedule_if_idle(state: &mut CommandRing, key: virtio::VirtioChildDeviceKey,
        work: sched::live::workqueue::WorkFn) -> bool {
        if state.running { return true; }
        state.running = true;
        if sched::live::workqueue::queue_work(work, key.raw() as usize) { return true; }
        state.clear();
        state.running = false;
        false
    }

    fn enqueue(&self, key: virtio::VirtioChildDeviceKey, kind: QueueKind, cmds: &[RuntimeCmd]) -> bool {
        self.admit(key, kind, cmds) == Admission::Queued
    }

    fn admit(&self, key: virtio::VirtioChildDeviceKey, kind: QueueKind, cmds: &[RuntimeCmd]) -> Admission {
        let mut state = self.state.lock_bh::<super::CtxBh>();
        Self::enqueue_locked(&mut state, key, kind, cmds)
    }

    /// Softirq half of CTRLQ admission.  The process half above excludes this
    /// softirq with `lock_bh`; the softirq itself takes the same short lock
    /// bare, exactly as the queue-lock contract requires.
    fn enqueue_from_softirq(&self, key: virtio::VirtioChildDeviceKey,
        kind: QueueKind, cmds: &[RuntimeCmd]) -> bool {
        let mut state = self.state.lock();
        Self::enqueue_locked(&mut state, key, kind, cmds) == Admission::Queued
    }

    fn enqueue_locked(state: &mut CommandRing, key: virtio::VirtioChildDeviceKey,
        kind: QueueKind, cmds: &[RuntimeCmd]) -> Admission {
        if cmds.iter().any(|cmd| cmd.ctrl() != matches!(kind, QueueKind::Ctrl)) { return Admission::Refused; }
        let work = match kind { QueueKind::Ctrl => ctrl_work, QueueKind::Cursor => cursor_work };
        if !state.push_if_space(cmds) { return Admission::Full; }
        if Self::schedule_if_idle(state, key, work) { Admission::Queued } else { Admission::Refused }
    }

    fn enqueue_present(&self, key: virtio::VirtioChildDeviceKey, res_id: u32,
        w: u32, h: u32, rect: present::Rect, upload: bool) -> bool {
        let mut state = self.state.lock_bh::<super::CtxBh>();
        let (cmds, n, bound) = state.present_plan(res_id, w, h, rect, upload);
        if n == 0 { return true; }
        if !state.push_if_space(&cmds[..n]) { return false; }
        if let Some(bound) = bound { state.bound = Some(bound); }
        Self::schedule_if_idle(&mut state, key, ctrl_work)
    }

    fn enqueue_destroy(&self, key: virtio::VirtioChildDeviceKey, res_id: u32) -> bool {
        let mut state = self.state.lock_bh::<super::CtxBh>();
        if !state.push_if_space(&[RuntimeCmd::DetachBacking { res_id }, RuntimeCmd::Unref { res_id }]) {
            return false;
        }
        if state.bound.is_some_and(|binding| binding.res_id == res_id) { state.bound = None; }
        Self::schedule_if_idle(&mut state, key, ctrl_work)
    }

    fn take(&self) -> Option<RuntimeCmd> {
        let mut state = self.state.lock_bh::<super::CtxBh>();
        let cmd = state.pop();
        if cmd.is_none() { state.running = false; }
        drop(state);
        self.space.wake_all();
        cmd
    }

    fn cancel(&self) {
        let mut state = self.state.lock_bh::<super::CtxBh>();
        state.clear();
        state.running = false;
        drop(state);
        self.space.wake_all();
    }

    fn has_space(&self, count: usize) -> bool { self.state.lock_bh::<super::CtxBh>().can_push(count) }

    fn running(&self) -> bool { self.state.lock_bh::<super::CtxBh>().running }

    fn irq(&self, key: virtio::VirtioChildDeviceKey, kind: QueueKind) {
        if self.completion_queued.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return;
        }
        let work = match kind { QueueKind::Ctrl => ctrl_completion_work, QueueKind::Cursor => cursor_completion_work };
        if sched::live::workqueue::queue_work(work, key.raw() as usize) { return; }
        self.completion_queued.store(false, Ordering::Release);
        // A full bounded workqueue must not strand a device completion. The
        // generic wake path is allocation-free and safe from this callback.
        self.wait.wake_all();
    }

    fn complete_irq_work(&self) {
        self.completion_queued.store(false, Ordering::Release);
        self.wait.wake_all();
    }
}

pub(super) struct RuntimeEvents {
    key: virtio::VirtioChildDeviceKey,
    ctrl: RuntimeQueue,
    cursor: RuntimeQueue,
    cancelled: AtomicBool,
    idle_wait: sched::live::WaitList,
}

impl RuntimeEvents {
    fn idle(&self) -> bool { !self.ctrl.running() && !self.cursor.running() }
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

pub(super) fn install(key: virtio::VirtioChildDeviceKey) -> bool {
    let mut entries = RUNTIME.lock_irqsave::<RuntimeIrq>();
    if entries.iter().any(|entry| entry.key == key) { return false; }
    entries.push(Arc::new(RuntimeEvents {
        key,
        ctrl: RuntimeQueue::new(),
        cursor: RuntimeQueue::new(),
        cancelled: AtomicBool::new(false),
        idle_wait: sched::live::WaitList::new(),
    }));
    true
}

pub(super) fn cancel(key: virtio::VirtioChildDeviceKey) {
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
    RUNTIME.lock_irqsave::<RuntimeIrq>().retain(|entry| !Arc::ptr_eq(entry, &events));
}

pub(super) fn enqueue_ctrl(key: virtio::VirtioChildDeviceKey, cmds: &[RuntimeCmd]) -> bool {
    let Some(events) = find(key) else { return false };
    if events.cancelled.load(Ordering::Acquire) { return false; }
    events.ctrl.enqueue(key, QueueKind::Ctrl, cmds)
}

/// Process-context CTRLQ admission that parks while the ring is full, the
/// way a virtqueue producer waits for free descriptors. False only when the
/// device is cancelled or the batch can never fit. # Sleeps: y # C: O(1)
pub(super) fn enqueue_ctrl_wait(key: virtio::VirtioChildDeviceKey, cmds: &[RuntimeCmd]) -> bool {
    let Some(events) = find(key) else { return false };
    if cmds.is_empty() || cmds.len() > COMMAND_CAPACITY { return false; }
    let cancelled = || events.cancelled.load(Ordering::Acquire);
    admit_waiting(cancelled, || events.ctrl.admit(key, QueueKind::Ctrl, cmds), || {
        // SAFETY: ioctl/process context with no driver lock held; `take`
        // and `cancel` wake `space` after every state change it waits on.
        unsafe {
            let _ = sched::live::wait_event_uninterruptible(&events.ctrl.space, || {
                cancelled() || events.ctrl.has_space(cmds.len())
            });
        }
    })
}

/// CTRLQ admission from the `FbconFlush` softirq. # C: O(1)
pub(super) fn enqueue_ctrl_from_softirq(key: virtio::VirtioChildDeviceKey,
    cmds: &[RuntimeCmd]) -> bool {
    let Some(events) = find(key) else { return false };
    if events.cancelled.load(Ordering::Acquire) { return false; }
    events.ctrl.enqueue_from_softirq(key, QueueKind::Ctrl, cmds)
}

/// The device's runtime owner is gone or cancelled. # C: O(devices)
pub(super) fn cancelled(key: virtio::VirtioChildDeviceKey) -> bool {
    find(key).is_none_or(|events| events.cancelled.load(Ordering::Acquire))
}

pub(super) fn enqueue_cursor(key: virtio::VirtioChildDeviceKey, cmds: &[RuntimeCmd]) -> bool {
    let Some(events) = find(key) else { return false };
    if events.cancelled.load(Ordering::Acquire) { return false; }
    events.cursor.enqueue(key, QueueKind::Cursor, cmds)
}

pub(super) fn enqueue_present(key: virtio::VirtioChildDeviceKey, res_id: u32,
    w: u32, h: u32, rect: present::Rect, upload: bool) -> bool {
    let Some(events) = find(key) else { return false };
    if events.cancelled.load(Ordering::Acquire) { return false; }
    events.ctrl.enqueue_present(key, res_id, w, h, rect, upload)
}

pub(super) fn enqueue_destroy(key: virtio::VirtioChildDeviceKey, res_id: u32) -> bool {
    let Some(events) = find(key) else { return false };
    if events.cancelled.load(Ordering::Acquire) { return false; }
    events.ctrl.enqueue_destroy(key, res_id)
}

pub(super) fn ctrlq_irq(key: virtio::VirtioChildDeviceKey) {
    if let Some(events) = find(key) { events.ctrl.irq(key, QueueKind::Ctrl); }
}

pub(super) fn cursorq_irq(key: virtio::VirtioChildDeviceKey) {
    if let Some(events) = find(key) { events.cursor.irq(key, QueueKind::Cursor); }
}

fn ctrl_completion_work(raw_key: usize) { complete_irq_work(raw_key, QueueKind::Ctrl); }
fn cursor_completion_work(raw_key: usize) { complete_irq_work(raw_key, QueueKind::Cursor); }

fn complete_irq_work(raw_key: usize, kind: QueueKind) {
    let key = virtio::VirtioChildDeviceKey::from_raw(raw_key as u32);
    let Some(events) = find(key) else { return };
    match kind { QueueKind::Ctrl => events.ctrl.complete_irq_work(), QueueKind::Cursor => events.cursor.complete_irq_work() }
}

fn ctrl_work(raw_key: usize) { run_queue(raw_key, QueueKind::Ctrl); }
fn cursor_work(raw_key: usize) { run_queue(raw_key, QueueKind::Cursor); }

fn run_queue(raw_key: usize, kind: QueueKind) {
    let key = virtio::VirtioChildDeviceKey::from_raw(raw_key as u32);
    let Some(events) = find(key) else { return };
    let queue = match kind { QueueKind::Ctrl => &events.ctrl, QueueKind::Cursor => &events.cursor };
    loop {
        if events.cancelled.load(Ordering::Acquire) {
            queue.cancel();
            events.idle_wait.wake_all();
            return;
        }
        let Some(cmd) = queue.take() else {
            events.idle_wait.wake_all();
            return;
        };
        if let Some(cursor) = cmd.after_ctrl() {
            if enqueue_cursor(key, &[cursor]) { continue; }
            cmd.abort();
            mark_quiesced(key);
            queue.cancel();
            events.idle_wait.wake_all();
            return;
        }
        let Some(mut owner) = take_queue(key, kind) else {
            cmd.abort();
            queue.cancel();
            events.idle_wait.wake_all();
            return;
        };
        let ok = match kind {
            // SAFETY: `take_queue` above handed this worker exclusive ownership of
            // `owner`, so `buf_va`/`buf_dma` name the one 4 KiB command frame paired
            // with `owner.queue` and nothing else can submit on it concurrently; the
            // worker runs in process context holding no driver lock, which is what
            // lets the submit sleep on the completion.
            QueueKind::Ctrl => unsafe {
                super::runtime_submit::submit_wait(owner.buf_va, owner.buf_dma, owner.dma_env,
                    |buf| cmd.encode_ctrl(buf), cmd.data(), cmd.resp_len(), &mut owner.queue,
                    &super::probe::CompletionWaits { wake: &queue.wait, cancelled: &events.cancelled })
            },
            // SAFETY: same exclusive `owner` ownership as the Ctrl arm; the cursor
            // path writes a disjoint offset in that frame and has no response
            // descriptor, so the frame is device-readable only.
            QueueKind::Cursor => unsafe {
                super::probe::submit_cursor_one_wait(owner.buf_va, owner.buf_dma,
                    |buf| cmd.encode_cursor(buf), &mut owner.queue, &queue.wait, &events.cancelled)
            },
        };
        if ok && matches!(kind, QueueKind::Ctrl) {
            cmd.retire(super::runtime_submit::response(owner.buf_va, cmd.resp_len()));
        } else if !ok {
            cmd.abort();
        }
        put_queue(key, kind, owner);
        if !ok {
            mark_quiesced(key);
            queue.cancel();
            events.idle_wait.wake_all();
            return;
        }
    }
}

struct TakenQueue {
    queue: virtio::VirtioSplitQueue,
    buf_va: *mut u8,
    buf_dma: u64,
    /// Kernel direct-map base and requester a payload run is mapped for.
    dma_env: (u64, pci::Bdf),
}

fn take_queue(key: virtio::VirtioChildDeviceKey, kind: QueueKind) -> Option<TakenQueue> {
    let mut ctxs = ctx_lock();
    let ctx = ctxs.iter_mut().find(|ctx| ctx.device_key == key)?;
    if ctx.quiesced { return None; }
    let queue = match kind { QueueKind::Ctrl => ctx.ctrlq.take(), QueueKind::Cursor => ctx.cursorq.take() }?;
    Some(TakenQueue { queue, buf_va: ctx.cmd_buf_va as *mut u8, buf_dma: ctx.cmd_buf_dma, dma_env: (ctx.hhdm, ctx.bdf) })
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

#[cfg(test)]
#[path = "runtime_queue/tests.rs"]
mod tests;
