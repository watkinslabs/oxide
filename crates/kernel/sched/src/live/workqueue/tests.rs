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

#[test]
fn reserved_work_runs_after_a_full_pool_and_coalesces_pending_submissions() {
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
    assert_eq!(pending_on(CPU), WORK_CAPACITY + 1);
    // SAFETY: this hosted fixture owns the pool and supplies process context.
    unsafe { drain(CPU); }
    assert_eq!(SEEN.load(Ordering::Acquire), WORK_CAPACITY + 1);
    assert_eq!(pending_on(CPU), 0);
}

#[test]
fn running_reserved_work_rearms_once_without_concurrent_execution() {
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
    // SAFETY: this hosted fixture owns the pool and supplies process context.
    unsafe { drain(CPU); }
    assert_eq!(completed_on(CPU), 2);
    assert_eq!(CALLS.load(Ordering::Acquire), 2);
}

#[test]
fn offline_reserved_work_reaches_a_saturated_survivor_once() {
    const FROM: usize = 9;
    const TO: usize = 10;
    static HITS: AtomicUsize = AtomicUsize::new(0);
    fn finish(_: usize) { HITS.fetch_add(1, Ordering::AcqRel); }
    static FINAL: StaticWork = StaticWork::new(finish, 0);
    reset(FROM);
    reset(TO);
    for _ in 0..WORK_CAPACITY { assert!(queue_work_on(TO, noop, 0)); }
    FINAL.schedule_on(FROM);
    assert!(evacuate_offline_with(FROM, |work| super::pool::enqueue_placed(TO, work)));
    assert!(offline_quiescent(FROM));
    FINAL.schedule_on(TO);
    // SAFETY: this hosted fixture owns both pools and supplies process context.
    unsafe { drain(TO); }
    assert_eq!(HITS.load(Ordering::Acquire), 1);
}
