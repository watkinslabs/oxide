use super::*;
use super::{pool::{drain, evacuate_offline_with, DONE, MAX_WORKERS_PER_CPU, QUEUE, WqIrq}, workers::worker_deficit};
use cpu::MAX_CPUS;
use core::sync::atomic::Ordering;
use core::sync::atomic::AtomicUsize;

// Cargo runs tests in parallel threads, and the rings + counters here are
// `static`. Each test therefore owns BOTH a distinct CPU slot and its own
// counters — sharing either makes results depend on scheduling order, which
// showed up immediately as two intermittent failures.
static HITS_FIFO: AtomicUsize = AtomicUsize::new(0);
static SUM_FIFO: AtomicUsize = AtomicUsize::new(0);
static HITS_WRAP: AtomicUsize = AtomicUsize::new(0);
static HITS_REQUEUE: AtomicUsize = AtomicUsize::new(0);

#[test]
fn blocked_worker_expands_only_for_queued_work() {
    assert_eq!(worker_deficit(0, 1, 1), 0);
    assert_eq!(worker_deficit(1, 0, 1), 0);
    assert_eq!(worker_deficit(3, 1, 1), 3);
    assert_eq!(worker_deficit(3, 3, 2), 3);
    assert_eq!(worker_deficit(1, 1, MAX_WORKERS_PER_CPU), 0);
}

fn fifo(arg: usize) {
    HITS_FIFO.fetch_add(1, Ordering::AcqRel);
    SUM_FIFO.fetch_add(arg, Ordering::AcqRel);
}
fn wrap(_arg: usize) { HITS_WRAP.fetch_add(1, Ordering::AcqRel); }
fn noop(_arg: usize) {}

/// Empty a slot's ring so a test starts from a known state.
fn reset(cpu: usize) {
    let mut g = QUEUE[cpu].lock_irqsave::<WqIrq>();
    while g.pop().is_some() {}
    g.dropped = 0;
    drop(g);
    DONE[cpu].store(0, Ordering::Release);
}

#[test]
fn queued_work_runs_in_fifo_order_and_counts() {
    const C: usize = 1;
    reset(C);
    assert!(queue_work_on(C, fifo, 10));
    assert!(queue_work_on(C, fifo, 20));
    assert_eq!(pending_on(C), 2);
    // SAFETY: host test, single-threaded within this test's own CPU slot.
    unsafe { drain(C); }
    assert_eq!(HITS_FIFO.load(Ordering::Acquire), 2);
    assert_eq!(SUM_FIFO.load(Ordering::Acquire), 30);
    assert_eq!(pending_on(C), 0);
    assert_eq!(completed_on(C), 2);
}

#[test]
fn a_full_ring_refuses_rather_than_dropping_silently() {
    const C: usize = 2;
    reset(C);
    for i in 0..WORK_CAPACITY {
        assert!(queue_work_on(C, noop, i), "ring must accept up to capacity");
    }
    assert!(!queue_work_on(C, noop, 999), "past capacity must return false");
    assert_eq!(dropped_on(C), 1, "a refusal must be counted, not hidden");
    assert_eq!(pending_on(C), WORK_CAPACITY);
    reset(C);
}

#[test]
fn ring_wraps_without_losing_items() {
    const C: usize = 3;
    reset(C);
    // Fill, drain, refill: exercises head/tail wrap past the array end.
    for i in 0..WORK_CAPACITY { assert!(queue_work_on(C, wrap, i)); }
    // SAFETY: host test, single-threaded within this test's own CPU slot.
    unsafe { drain(C); }
    assert_eq!(completed_on(C), WORK_CAPACITY as u64);
    for i in 0..WORK_CAPACITY { assert!(queue_work_on(C, wrap, i), "slot {i} after wrap"); }
    assert_eq!(pending_on(C), WORK_CAPACITY);
    // SAFETY: host test, single-threaded within this test's own CPU slot.
    unsafe { drain(C); }
    assert_eq!(completed_on(C), 2 * WORK_CAPACITY as u64);
    assert_eq!(HITS_WRAP.load(Ordering::Acquire), 2 * WORK_CAPACITY);
}

/// The drain must pop BEFORE running and release the ring lock across the
/// call. Written as `while let Some(w) = lock().pop()` the temporary guard
/// lives for the whole loop body, and this test deadlocks — which is how
/// that bug was found.
#[test]
fn work_may_queue_more_work() {
    const C: usize = 4;
    reset(C);
    fn requeue(arg: usize) {
        HITS_REQUEUE.fetch_add(1, Ordering::AcqRel);
        if arg > 0 { queue_work_on(4, requeue, arg - 1); }
    }
    assert!(queue_work_on(C, requeue, 3));
    // SAFETY: host test, single-threaded within this test's own CPU slot.
    unsafe { drain(C); }
    assert_eq!(HITS_REQUEUE.load(Ordering::Acquire), 4, "3 re-queues plus the original");
    assert_eq!(pending_on(C), 0);
}

#[test]
fn out_of_range_cpu_is_refused() {
    assert!(!queue_work_on(MAX_CPUS, noop, 0));
    assert_eq!(pending_on(MAX_CPUS), 0);
    assert_eq!(completed_on(MAX_CPUS), 0);
    assert_eq!(dropped_on(MAX_CPUS), 0);
}

#[test]
fn offline_pool_evacuation_preserves_fifo_work() {
    const C: usize = 5;
    reset(C);
    assert!(queue_work_on(C, noop, 10));
    assert!(queue_work_on(C, noop, 20));
    assert!(!offline_quiescent(C),
        "positive control: parking workers alone leaves queued work behind");
    let mut moved = std::vec::Vec::new();
    assert!(evacuate_offline_with(C, |work| { moved.push(work.arg); true }));
    assert_eq!(moved, std::vec![10, 20]);
    assert!(offline_quiescent(C));
}

#[test]
fn failed_pool_evacuation_restores_the_source_head() {
    const C: usize = 6;
    reset(C);
    assert!(queue_work_on(C, noop, 10));
    assert!(queue_work_on(C, noop, 20));
    assert!(!evacuate_offline_with(C, |_| false));
    let mut queue = QUEUE[C].lock_irqsave::<WqIrq>();
    assert_eq!(queue.pop().map(|work| work.arg), Some(10));
    assert_eq!(queue.pop().map(|work| work.arg), Some(20));
}

fn run_handoff() {
    // SAFETY: the hosted fixture owns the process drainer, without locks held.
    unsafe { crate::bh::do_softirq_process(); }
}

#[test]
fn reserved_work_runs_after_a_full_pool_and_coalesces_pending_submissions() {
    let _serial = crate::tests::common::hosted_global_test_lock();
    super::incoming::install();
    const CPU: usize = 7;
    static SEEN: AtomicUsize = AtomicUsize::new(0);
    fn normal(_: usize) { SEEN.fetch_add(1, Ordering::AcqRel); }
    fn finish(_: usize) { assert_eq!(SEEN.fetch_add(1, Ordering::AcqRel), WORK_CAPACITY); }
    static FINAL: StaticWork = StaticWork::new(finish, 0);

    reset(CPU);
    for _ in 0..WORK_CAPACITY { assert!(queue_work_on(CPU, normal, 0)); }
    assert!(!queue_work_on(CPU, normal, 0));
    FINAL.schedule_on(CPU);
    FINAL.schedule_on(CPU);
    run_handoff();
    assert_eq!(pending_on(CPU), WORK_CAPACITY + 1);
    // SAFETY: this hosted fixture owns the pool and supplies process context.
    unsafe { drain(CPU); }
    assert_eq!(SEEN.load(Ordering::Acquire), WORK_CAPACITY + 1);
    assert_eq!(pending_on(CPU), 0);
}

#[test]
fn running_reserved_work_rearms_once_without_concurrent_execution() {
    let _serial = crate::tests::common::hosted_global_test_lock();
    super::incoming::install();
    const CPU: usize = 8;
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn run(_: usize) {
        if CALLS.fetch_add(1, Ordering::AcqRel) == 0 {
            JOB.schedule_on(CPU);
            JOB.schedule_on(CPU);
            assert_eq!(pending_on(CPU), 0, "another worker could enter the active callback");
        }
    }
    static JOB: StaticWork = StaticWork::new(run, 0);

    reset(CPU);
    JOB.schedule_on(CPU);
    run_handoff();
    // SAFETY: this hosted fixture owns the pool and supplies process context.
    unsafe { drain(CPU); }
    assert_eq!(completed_on(CPU), 2);
    assert_eq!(CALLS.load(Ordering::Acquire), 2);
}

#[test]
fn offline_reserved_work_reaches_a_saturated_survivor_once() {
    let _serial = crate::tests::common::hosted_global_test_lock();
    super::incoming::install();
    const FROM: usize = 9;
    const TO: usize = 10;
    static HITS: AtomicUsize = AtomicUsize::new(0);
    fn finish(_: usize) { HITS.fetch_add(1, Ordering::AcqRel); }
    static FINAL: StaticWork = StaticWork::new(finish, 0);
    reset(FROM);
    reset(TO);
    for _ in 0..WORK_CAPACITY { assert!(queue_work_on(TO, noop, 0)); }
    FINAL.schedule_on(FROM);
    assert!(offline_quiescent(FROM), "globally staged work cannot pin the old pool");
    run_handoff();
    assert!(evacuate_offline_with(FROM, |work| super::pool::enqueue_placed(TO, work)));
    assert!(offline_quiescent(FROM));
    FINAL.schedule_on(TO);
    // SAFETY: this hosted fixture owns both pools and supplies process context.
    unsafe { drain(TO); }
    assert_eq!(HITS.load(Ordering::Acquire), 1);
}

#[cfg(feature = "debug-lockdep")]
mod producer_locks {
    use core::cell::Cell;
    use sync::lock_order::Event;

    std::thread_local! {
        static TRACKING: Cell<bool> = const { Cell::new(false) };
        static SOCKET: Cell<bool> = const { Cell::new(false) };
        static NESTED: Cell<Option<&'static str>> = const { Cell::new(None) };
    }

    /// Observe acquisitions in the hosted producer. # C: O(1)
    pub(super) fn start() {
        sync::lock_order::set_hook(|event| {
            if let Event::Acquire { name, .. } = event {
                if TRACKING.get() {
                    if SOCKET.get() { NESTED.set(Some(name)); }
                    else if name == "Socket" { SOCKET.set(true); }
                }
            }
        });
        TRACKING.set(true);
    }

    /// End the measurement before releasing the socket. # C: O(1)
    pub(super) fn stop() { TRACKING.set(false); }

    /// Restore lockdep and report the measured acquisitions. # C: O(1)
    pub(super) fn verify() {
        crate::preempt::install_lockdep();
        assert!(SOCKET.get(), "the real Socket acquisition was observed");
        assert_eq!(NESTED.get(), None, "reserved work acquired a lock under Socket");
    }
}

#[test]
fn socket_bh_final_work_reaches_pool_only_after_process_handoff() {
    let _serial = crate::tests::common::hosted_global_test_lock();
    const CPU: usize = 11;
    static HITS: AtomicUsize = AtomicUsize::new(0);
    fn finish(arg: usize) {
        assert_eq!(arg, 117);
        assert!(!crate::preempt::in_interrupt());
        HITS.fetch_add(1, Ordering::Relaxed);
    }
    static JOB: StaticWork = StaticWork::new(finish, 117);
    let socket = sync::Spinlock::<(), sync::Socket>::new(());
    super::incoming::install();
    reset(CPU);
    #[cfg(feature = "debug-lockdep")]
    producer_locks::start();
    {
        let _socket = socket.lock_bh::<crate::bh::SchedBh>();
        assert!(crate::preempt::in_interrupt());
        JOB.schedule_on(CPU);
        JOB.schedule_on(CPU);
        #[cfg(feature = "debug-lockdep")]
        producer_locks::stop();
    }
    #[cfg(feature = "debug-lockdep")]
    producer_locks::verify();
    assert_eq!(pending_on(CPU), 0, "socket-locked producer entered the worker pool");
    run_handoff();
    assert_eq!(pending_on(CPU), 1);
    assert_eq!(HITS.load(Ordering::Relaxed), 0);
    // SAFETY: the worker callback may sleep and this fixture owns the pool.
    unsafe { drain(CPU); }
    assert_eq!(HITS.load(Ordering::Relaxed), 1);
}

#[test]
fn one_shot_work_survives_a_full_pool_and_evacuation() {
    const SRC: usize = 13;
    const DST: usize = 14;
    static HITS: AtomicUsize = AtomicUsize::new(0);
    let _serial = crate::tests::common::hosted_global_test_lock();
    reset(SRC);
    reset(DST);
    for _ in 0..WORK_CAPACITY {
        assert!(queue_work_on(SRC, noop, 0));
        assert!(queue_work_on(DST, noop, 0));
    }
    let job = OneShotWork::new(|arg| { HITS.fetch_add(arg, Ordering::AcqRel); });
    super::incoming::install();
    job.schedule_on(SRC, 7);
    assert_eq!(pending_on(SRC), WORK_CAPACITY);
    run_handoff();
    assert_eq!(HITS.load(Ordering::Acquire), 0);
    // A pool slot at the head cannot move to the full target. Restore it.
    assert!(!evacuate_offline_with(SRC, |work| super::pool::enqueue_placed(DST, work)));
    // SAFETY: this test owns both hosted process-context pools.
    unsafe { drain(DST); }
    assert!(evacuate_offline_with(SRC, |work| super::pool::enqueue_placed(DST, work)));
    assert_eq!(pending_on(DST), WORK_CAPACITY + 1);
    // SAFETY: the target pool is exclusive to this hosted fixture.
    unsafe { drain(DST); }
    assert_eq!(HITS.swap(0, Ordering::AcqRel), 7);
}
