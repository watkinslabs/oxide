use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use cpu::MAX_CPUS;
use sync::{Spinlock, Workqueue as WorkClass};

use crate::live::WaitList;

/// A queued item. A bare `fn(usize)` rather than a boxed closure: `07§5`
/// forbids `dyn` on these paths, and an embedded arg matches Linux's
/// `container_of(work, ...)` idiom without an allocation.
pub type WorkFn = fn(usize);

#[derive(Copy, Clone)]
pub(super) struct Work {
    pub(super) func: WorkFn,
    pub(super) arg: usize,
    pub(super) reserved: Option<Reservation>,
}

/// Per-CPU ring depth. Deep enough that a burst of deferrals from one ISR
/// storm fits; small enough to stay a fixed cost per CPU.
pub const WORK_CAPACITY: usize = 64;
pub(super) const MAX_WORKERS_PER_CPU: usize = WORK_CAPACITY;

use super::queue::{Reservation, Ring};

const EMPTY: Spinlock<Ring, WorkClass> = Spinlock::new(Ring::new());
pub(super) static QUEUE: [Spinlock<Ring, WorkClass>; MAX_CPUS] = [EMPTY; MAX_CPUS];
pub(super) static WAIT: [WaitList; MAX_CPUS] = [const { WaitList::new() }; MAX_CPUS];
pub(super) static MANAGER_WAIT: [WaitList; MAX_CPUS] = [const { WaitList::new() }; MAX_CPUS];
pub(super) static WORKERS: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];
pub(super) static ACTIVE: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];
/// Items completed per CPU — lets `flush_on` observe forward progress and
/// gives the tests something to assert without a global barrier.
pub(super) static DONE: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Arch IRQ gate for the ring. `queue_work` runs in hard-IRQ context, so the
/// process-context side must mask interrupts or the ISR spins on it forever
/// (`06§3.1`) — the same rule every other ISR-shared lock in this tree follows.
#[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
pub(super) type WqIrq = hal_x86_64::X86IrqGate;
#[cfg(all(target_os = "oxide-kernel", target_arch = "aarch64"))]
pub(super) type WqIrq = hal_aarch64::ArmIrqGate;
#[cfg(not(target_os = "oxide-kernel"))]
pub(super) type WqIrq = sync::NoopIrq;

/// Read the calling CPU index. # C: O(1)
#[inline]
pub(super) fn this_cpu() -> usize {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    { use hal::CpuOps; (hal_x86_64::X86CpuOps::current_cpu() as usize).min(MAX_CPUS - 1) }
    #[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
    { use hal::CpuOps; (hal_aarch64::ArmCpuOps::current_cpu() as usize).min(MAX_CPUS - 1) }
    #[cfg(not(target_os = "oxide-kernel"))]
    { 0 }
}

/// Queue `func(arg)` to run in process context on `cpu` (Linux
/// `queue_work_on`). Returns false if that CPU's ring is full or the index is
/// out of range — the caller decides, nothing is dropped silently.
///
/// Safe from ANY context, including a hard-IRQ handler: no allocation, and the
/// ring lock is irqsave.
/// # C: O(1)
/// # Ctx: any, including hard IRQ
pub fn queue_work_on(cpu: usize, func: WorkFn, arg: usize) -> bool {
    if cpu >= MAX_CPUS { return false; }
    enqueue_placed(cpu, Work { func, arg, reserved: None })
}

/// Select an active pool and enqueue the item. # C: O(1) on an active target, O(CPUs) when redirected
pub(super) fn enqueue_placed(cpu: usize, work: Work) -> bool {
    #[cfg(target_os = "oxide-kernel")]
    {
        // Keep the old ACTIVE observation live through the ring commit. CPU
        // down clears ACTIVE and waits this RCU read side before evacuating
        // the closed pool. An explicitly inactive target is served by the
        // first active pool, matching Linux's disassociated worker-pool shape.
        if let Some(_placement) = cpu::smp::placement_guard(cpu as u32) {
            return enqueue_exact(cpu, work);
        }
        for target in 0..MAX_CPUS {
            if let Some(_placement) = cpu::smp::placement_guard(target as u32) {
                return enqueue_exact(target, work);
            }
        }
        false
    }
    #[cfg(not(target_os = "oxide-kernel"))]
    { enqueue_exact(cpu, work) }
}

fn enqueue_exact(cpu: usize, work: Work) -> bool {
    let queued = QUEUE[cpu].lock_irqsave::<WqIrq>().push(work);
    if queued {
        // Wake outside the ring lock: the worker's first act is to take it.
        WAIT[cpu].wake_one();
        MANAGER_WAIT[cpu].wake_one();
    }
    queued
}

/// Move a closed CPU's pending pool to active workers. The ACTIVE grace has
/// ended before this is called, so no old target publisher can append behind
/// the scan. A full survivor queue restores the source head for retry.
/// # C: O(pending * active CPUs)
pub(crate) fn evacuate_offline(cpu: usize) -> bool {
    if cpu >= MAX_CPUS || cpu::smp::is_active(cpu as u32) { return false; }
    evacuate_offline_with(cpu, |work| enqueue_placed(cpu, work))
}

/// Transfer each queued item until admission fails or the pool empties. # C: O(items) plus enqueue costs
pub(super) fn evacuate_offline_with(cpu: usize, mut enqueue: impl FnMut(Work) -> bool) -> bool {
    if ACTIVE[cpu].load(Ordering::Acquire) != 0 { return false; }
    loop {
        let next = QUEUE[cpu].lock_irqsave::<WqIrq>().pop();
        let Some(work) = next else { return true; };
        if enqueue(work) { continue; }
        let restored = QUEUE[cpu].lock_irqsave::<WqIrq>().push_front(work);
        hal::kassert!(restored, "closed workqueue lost its evacuated head");
        return false;
    }
}

/// Whether a closed pool owns neither queued nor executing work. # C: O(1)
pub(crate) fn offline_quiescent(cpu: usize) -> bool {
    cpu < MAX_CPUS && ACTIVE[cpu].load(Ordering::Acquire) == 0
        && pending_on(cpu) == 0
}

/// Queue on the calling CPU (Linux `queue_work` on the bound workqueue).
/// # C: O(1)
/// # Ctx: any, including hard IRQ
pub fn queue_work(func: WorkFn, arg: usize) -> bool {
    queue_work_on(this_cpu(), func, arg)
}

/// Drive an existing pool from a hosted process-context worker.
/// # Safety
/// The caller provides exclusive hosted worker control of a valid CPU pool
/// and a sleepable context with interrupts enabled and no locks held.
/// # C: O(staged work × CPUs + queued work) plus callback costs
#[cfg(any(test, feature = "hosted"))]
pub unsafe fn drain_hosted(cpu: usize) {
    super::incoming::install();
    // SAFETY: hosted worker control includes the lock-free process handoff
    // normally driven by ksoftirqd before the kworker runs.
    unsafe { crate::bh::do_softirq_process(); drain(cpu); }
}

/// Items this CPU's worker has completed. Monotonic.
/// # C: O(1)
pub fn completed_on(cpu: usize) -> u64 {
    if cpu >= MAX_CPUS { return 0; }
    DONE[cpu].load(Ordering::Acquire)
}

/// Items refused because the ring was full. Non-zero means the queue is
/// saturating and the capacity or the producer needs looking at.
/// # C: O(1)
pub fn dropped_on(cpu: usize) -> u64 {
    if cpu >= MAX_CPUS { return 0; }
    QUEUE[cpu].lock_irqsave::<WqIrq>().dropped
}

/// Pending items on `cpu`.
/// # C: O(1)
pub fn pending_on(cpu: usize) -> usize {
    if cpu >= MAX_CPUS { return 0; }
    QUEUE[cpu].lock_irqsave::<WqIrq>().len
}

/// Run every item currently queued on `cpu`, in FIFO order. Each item is
/// popped BEFORE it runs and the lock is released across the call, so a work
/// function may sleep, may take a mutex, and may queue more work.
/// # SAFETY: process context only — the items are permitted to sleep.
/// # C: O(queued work)
pub(super) unsafe fn drain(cpu: usize) {
    loop {
        // The pop MUST be its own statement. In `while let Some(w) =
        // lock().pop()`, the temporary guard lives for the whole loop body, so
        // the ring lock would be held across the work call — and a work item
        // that queues more work then deadlocks against itself. Binding the
        // popped value first ends the guard's temporary scope here.
        let next = {
            let mut pool = QUEUE[cpu].lock_irqsave::<WqIrq>();
            let work = pool.pop();
            if work.is_some() { ACTIVE[cpu].fetch_add(1, Ordering::AcqRel); }
            work
        };
        let Some(w) = next else { return };
        MANAGER_WAIT[cpu].wake_one();
        if let Some(Reservation::Static(node)) = w.reserved { node.begin(); }
        (w.func)(w.arg);
        if let Some(Reservation::Static(node)) = w.reserved { node.finish(cpu); }
        ACTIVE[cpu].fetch_sub(1, Ordering::AcqRel);
        DONE[cpu].fetch_add(1, Ordering::AcqRel);
    }
}
