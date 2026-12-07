use super::super::common::{idle, normal, rt};
use crate::cfs::CfsRunqueue;
use crate::runqueue::RunqueueInner;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;

#[test]
fn rq_sched_yield_normal_forfeits_cfs_position() {
    let mut rq = RunqueueInner::new(0, idle(0));
    let current = normal(1, 0, 1024);
    rq.enqueue(normal(2, 0, 1024));
    rq.enqueue(normal(3, 5, 1024));

    rq.yield_current_task(&current);
    rq.enqueue(Arc::clone(&current));

    assert_eq!(rq.pick_next_task().tid, 2);
    assert_eq!(rq.pick_next_task().tid, 3);
    assert_eq!(rq.pick_next_task().tid, 1);
}

#[test]
fn rq_sched_yield_rt_requeues_current_at_fifo_tail() {
    let mut rq = RunqueueInner::new(0, idle(0));
    let current = rt(1, 50);
    rq.enqueue(rt(2, 50));

    rq.yield_current_task(&current);
    rq.enqueue(Arc::clone(&current));

    assert_eq!(rq.pick_next_task().tid, 2);
    assert_eq!(rq.pick_next_task().tid, 1);
}

#[test]
fn isolated_current_stays_out_of_the_class_tree() {
    let mut rq = RunqueueInner::new(0, idle(0));
    let current = normal(1, 0, 1024);
    assert!(rq.retain_current_without_pick(&current));
    assert_eq!(rq.nr_running(), 0);
    rq.enqueue(normal(2, 0, 1024));
    assert!(!rq.retain_current_without_pick(&current));
}

#[test]
fn retained_rt_current_consumes_tail_rotation_debt() {
    let rq = RunqueueInner::new(0, idle(0));
    let current = rt(1, 50);
    current.rt_requeue_tail.store(true, Ordering::Release);
    assert!(rq.retain_current_without_pick(&current));
    assert!(!current.rt_requeue_tail.load(Ordering::Acquire));
}

#[test]
fn cfs_rotation_is_round_robin_for_equal_weight() {
    let mut q = CfsRunqueue::new();
    let tasks = [normal(1, 0, 1024), normal(2, 0, 1024), normal(3, 0, 1024)];
    for t in tasks.iter() { q.enqueue(Arc::clone(t)); }
    const SLICE: u64 = 1000;
    let mut order = alloc::vec::Vec::new();
    for _ in 0..9 {
        let t = q.pick_leftmost().unwrap();
        order.push(t.tid);
        t.sched.se.vruntime.fetch_add(SLICE, Ordering::AcqRel);
        q.enqueue(t);
    }
    assert_eq!(order, alloc::vec![1u32, 2, 3, 1, 2, 3, 1, 2, 3],
        "equal-weight tasks must round-robin in stable order");
}

// Linux keeps task `on_rq == QUEUED` while a running runnable entity is off
// its class tree. The exact task selected by policy receives `on_cpu`, paired
// against
// `try_to_wake_up`'s `smp_load_acquire(&p->on_cpu)`:
//
//   __schedule() (switch to task 'p')      try_to_wake_up()
//     STORE p->on_cpu = 1                    LOAD p->on_rq
//   __schedule() (put 'p' to sleep)
//     STORE p->on_rq = 0                     LOAD p->on_cpu
//
// Invariant: a task must be running (on_cpu == 1) to remove itself from the
// runqueue — so a reader must never observe BOTH clear for a task being
// switched to. `Task::pending_wake` is that reader.

use crate::task::PendingWake;

#[test]
fn claiming_pick_preserves_on_rq_and_clears_class_membership() {
    let mut rq = RunqueueInner::new(0, idle(0));
    let t = normal(30, 0, 1024);
    rq.enqueue(Arc::clone(&t));
    assert!(t.on_rq.load(Ordering::Acquire));
    assert!(t.on_class_rq.load(Ordering::Acquire));

    let (picked, already) = rq.pick_next_task_claim();

    assert_eq!(picked.tid, 30);
    assert!(!already, "nobody owned this task before the pick");
    assert!(picked.on_cpu.load(Ordering::Acquire), "prepare_task(next) did not publish on_cpu");
    assert!(picked.on_rq.is_queued(Ordering::Acquire),
        "a running runnable task must remain canonically queued");
    assert!(!picked.on_class_rq.load(Ordering::Acquire),
        "the pick must take the entity out of its class tree");
}

/// The ownership claim must apply to the exact entity selected by EEVDF. The
/// policy peek and pick share the same ordering, so this test verifies the
/// selected entity directly and ensures the other fair entities remain clear.
#[test]
fn claiming_pick_owns_the_exact_eevdf_selected_task() {
    let mut rq = RunqueueInner::new(0, idle(0));
    let leftmost = normal(34, 100, 1024);
    let selected = normal(35, 200, 1024);
    let ineligible = normal(36, 300, 1024);
    rq.enqueue(Arc::clone(&leftmost));
    rq.enqueue(Arc::clone(&selected));
    rq.enqueue(Arc::clone(&ineligible));

    leftmost.sched.se.deadline.store(900, Ordering::Release);
    selected.sched.se.deadline.store(500, Ordering::Release);
    ineligible.sched.se.deadline.store(1, Ordering::Release);
    assert_eq!(rq.peek_next_task().tid, selected.tid,
        "the peek must expose the same EEVDF entity that pick will claim");

    let (picked, already) = rq.pick_next_task_claim();

    assert_eq!(picked.tid, selected.tid);
    assert!(!already, "the selected task started unowned");
    assert!(selected.on_cpu.load(Ordering::Acquire),
        "prepare_task must claim the task returned by policy selection");
    assert!(!leftmost.on_cpu.load(Ordering::Acquire),
        "a non-selected fair-tree task must not retain CPU ownership");
    assert!(!ineligible.on_cpu.load(Ordering::Acquire),
        "an ineligible fair task must not retain CPU ownership");
}

/// The window the store order closes: at EVERY point observable by a
/// concurrent wake-list drain, the task being switched to remains runnable,
/// so another wake is redundant rather than safe to enqueue.
#[test]
fn a_task_being_switched_to_is_never_reported_enqueueable() {
    let mut rq = RunqueueInner::new(0, idle(0));
    let t = normal(31, 0, 1024);
    rq.enqueue(Arc::clone(&t));

    // Before the pick: queued, so a drain drops the wake.
    assert!(matches!(t.pending_wake(core::ptr::null_mut()), PendingWake::Drop));

    let (picked, _) = rq.pick_next_task_claim();

    // After the pick: canonically queued and executing, so a drain drops it.
    assert!(matches!(picked.pending_wake(core::ptr::null_mut()), PendingWake::Drop),
        "a task mid-switch-to was reported ready to enqueue on another CPU");
}

/// Reproduces the old split-source model by clearing canonical `on_rq` when
/// the class tree removes the entity. The wake probe must expose that window.
#[test]
fn probe_detects_the_pre_fix_pick_then_claim_window() {
    let mut rq = RunqueueInner::new(0, idle(0));
    let t = normal(32, 0, 1024);
    rq.enqueue(Arc::clone(&t));

    // Pre-fix body: class pick incorrectly clears task on_rq before on_cpu.
    let picked = rq.pick_next_task();
    picked.on_rq.store(false, Ordering::Release);
    assert!(matches!(picked.pending_wake(core::ptr::null_mut()), PendingWake::Ready),
        "probe failed to observe the falsely-enqueueable window Linux warns about");
    picked.on_cpu.store(true, Ordering::Release);
}

/// A re-pick of the task already running here (`schedule()` selecting `prev`
/// again) reports `already == true`; that is the signal `schedule()` uses to
/// distinguish its own task from one another CPU owns.
#[test]
fn claiming_pick_reports_an_already_owned_task() {
    let mut rq = RunqueueInner::new(0, idle(0));
    let t = normal(33, 0, 1024);
    t.on_cpu.store(true, Ordering::Release);
    rq.enqueue(Arc::clone(&t));

    let (picked, already) = rq.pick_next_task_claim();

    assert_eq!(picked.tid, 33);
    assert!(already, "an already-executing task must be reported as already owned");
}

/// Falling through to idle claims the idle task, not a stale tree entry.
#[test]
fn claiming_pick_of_an_empty_runqueue_claims_idle() {
    let id = idle(0);
    let mut rq = RunqueueInner::new(0, Arc::clone(&id));

    let (picked, already) = rq.pick_next_task_claim();

    assert_eq!(picked.tid, id.tid);
    assert!(!already);
    assert!(id.on_cpu.load(Ordering::Acquire));
}

// ---------------------------------------------------------------------------
// put_prev_task position: what separates SCHED_FIFO from SCHED_RR
// ---------------------------------------------------------------------------

#[test]
fn a_preempted_rt_task_resumes_ahead_of_its_equal_priority_peers() {
    let mut rq = RunqueueInner::new(0, idle(0));
    let current = rt(1, 50);
    rq.enqueue(rt(2, 50));
    rq.enqueue(rt(3, 50));

    // Involuntary preemption: nothing marked the task as having given up its
    // turn, so it must come back at the HEAD and be picked again first.
    rq.put_prev_task(Arc::clone(&current));

    assert_eq!(rq.pick_next_task().tid, 1);
    assert_eq!(rq.pick_next_task().tid, 2);
    assert_eq!(rq.pick_next_task().tid, 3);
}

#[test]
fn repeated_preemption_never_demotes_a_fifo_task() {
    // The regression: every put_prev_task used to push to the tail, so N
    // preemptions moved a FIFO task N places back through its peers.
    let mut rq = RunqueueInner::new(0, idle(0));
    let current = rt(1, 50);
    rq.enqueue(rt(2, 50));

    for _ in 0..50 {
        rq.put_prev_task(Arc::clone(&current));
        assert_eq!(rq.pick_next_task().tid, 1);
    }
    assert_eq!(rq.pick_next_task().tid, 2);
}

#[test]
fn a_spent_round_robin_quantum_rotates_the_task() {
    let mut rq = RunqueueInner::new(0, idle(0));
    let current = rt(1, 50);
    rq.enqueue(rt(2, 50));
    rq.enqueue(rt(3, 50));

    // What the tick sets when an RR quantum runs out with a peer present.
    current.rt_requeue_tail.store(true, Ordering::Release);
    rq.put_prev_task(Arc::clone(&current));

    assert_eq!(rq.pick_next_task().tid, 2);
    assert_eq!(rq.pick_next_task().tid, 3);
    assert_eq!(rq.pick_next_task().tid, 1);
}

#[test]
fn the_rotation_request_is_consumed_by_one_requeue() {
    // A single spent quantum must rotate the task once, not forever.
    let mut rq = RunqueueInner::new(0, idle(0));
    let current = rt(1, 50);
    rq.enqueue(rt(2, 50));

    current.rt_requeue_tail.store(true, Ordering::Release);
    rq.put_prev_task(Arc::clone(&current));
    assert!(!current.rt_requeue_tail.load(Ordering::Acquire));
    assert_eq!(rq.pick_next_task().tid, 2);

    // Next preemption is involuntary again, so the task keeps its place.
    rq.put_prev_task(Arc::clone(&current));
    assert_eq!(rq.pick_next_task().tid, 1);
}

#[test]
fn a_woken_rt_task_joins_behind_an_equal_priority_task_already_waiting() {
    // The head position is for a preempted task only; a fresh wakeup must not
    // jump ahead of a peer that has been waiting.
    let mut rq = RunqueueInner::new(0, idle(0));
    rq.enqueue(rt(2, 50));
    rq.enqueue(rt(3, 50));

    assert_eq!(rq.pick_next_task().tid, 2);
    assert_eq!(rq.pick_next_task().tid, 3);
}

#[test]
fn priority_still_beats_position() {
    let mut rq = RunqueueInner::new(0, idle(0));
    let current = rt(1, 50);
    rq.enqueue(rt(2, 60));

    // Head-of-its-own-bucket does not promote a task above a higher priority.
    rq.put_prev_task(Arc::clone(&current));
    assert_eq!(rq.pick_next_task().tid, 2);
    assert_eq!(rq.pick_next_task().tid, 1);
}
