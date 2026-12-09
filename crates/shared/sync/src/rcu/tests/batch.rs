//! RCU core batch limits: a pass invokes `BLIMIT` elapsed callbacks, then
//! yields when the CPU has other work, and requeues the rest at the head of
//! the done list so queue order survives the split.

use super::*;
use super::batch::{Batch, CoreEnv, BLIMIT, MAX_BLIMIT, QHIMARK, RESCHED_NS, TIME_CHECK_STRIDE};
use std::sync::Mutex;

/// A CPU with a reschedule pending: every pass stops at its limit.
struct Busy;
impl CoreEnv for Busy {
    fn need_resched(&self) -> bool { true }
    fn idle(&self) -> bool { false }
    fn now_ns(&self) -> u64 { 0 }
}

/// Queue `n` callbacks that append their index to `log`.
fn queue_logged(n: usize, log: &StdArc<Mutex<Vec<usize>>>) {
    for i in 0..n {
        let l = log.clone();
        call_rcu(Box::new(move || l.lock().unwrap().push(i)));
    }
}

/// Drive passes until the queued callbacks' grace period has elapsed and the
/// first batch ran; returns that pass's "more remain" verdict.
fn first_invoking_pass<E: CoreEnv>(env: &E) -> bool {
    for _ in 0..8 {
        note_qs();
        let before = invoked_callbacks();
        let more = rcu_core(env);
        if invoked_callbacks() != before { return more; }
    }
    panic!("grace period never elapsed");
}

#[test]
fn busy_cpu_pass_stops_at_the_limit_and_requeues_in_order() {
    let _g = guard();
    let log = StdArc::new(Mutex::new(Vec::new()));
    queue_logged(25, &log);
    assert!(first_invoking_pass(&Busy), "15 elapsed callbacks remain after the first batch");
    assert_eq!(log.lock().unwrap().len(), BLIMIT);
    assert!(rcu_core(&Busy));
    assert_eq!(log.lock().unwrap().len(), 2 * BLIMIT);
    assert!(!rcu_core(&Busy), "last partial batch empties the done list");
    assert_eq!(*log.lock().unwrap(), (0..25).collect::<Vec<_>>(), "requeue keeps queue order");
    assert_eq!(pending_callbacks(), 0);
    assert!(!rcu_pending());
}

#[test]
fn idle_cpu_pass_runs_every_elapsed_callback() {
    let _g = guard();
    let log = StdArc::new(Mutex::new(Vec::new()));
    queue_logged(25, &log);
    assert!(rcu_pending(), "queued callbacks need core processing");
    assert!(!first_invoking_pass(&batch::Unthrottled));
    assert_eq!(log.lock().unwrap().len(), 25, "an idle CPU has nothing to yield to");
    assert!(!rcu_pending());
}

#[test]
fn limit_scales_with_the_ready_backlog_and_large_passes_are_timed() {
    assert_eq!(Batch::new(BLIMIT, 100, 0), Batch { bl: BLIMIT, tlimit: None });
    assert_eq!(Batch::new(BLIMIT, 20 << 7, 0).bl, 20);
    let big = Batch::new(BLIMIT, 101 << 7, 5);
    assert_eq!(big, Batch { bl: 101, tlimit: Some(5 + RESCHED_NS) });
    struct Late;
    impl CoreEnv for Late {
        fn need_resched(&self) -> bool { false }
        fn idle(&self) -> bool { true }
        fn now_ns(&self) -> u64 { u64::MAX }
    }
    assert!(!big.stop(TIME_CHECK_STRIDE - 1, &Late), "clock sampled once per stride");
    assert!(big.stop(TIME_CHECK_STRIDE, &Late), "past the deadline the pass yields");
    assert!(!Batch::new(BLIMIT, 0, 0).stop(TIME_CHECK_STRIDE, &Late), "small pass is count-bounded only");
}

#[test]
fn flood_raises_the_limit_until_the_queue_drains() {
    let _g = guard();
    for _ in 0..=QHIMARK { call_rcu(Box::new(|| {})); }
    assert_eq!(batch::limit(), MAX_BLIMIT);
    first_invoking_pass(&Busy);
    assert_eq!(pending_callbacks(), QHIMARK + 1 - MAX_BLIMIT, "flood pass runs MAX_BLIMIT");
    assert_eq!(batch::limit(), BLIMIT, "limit reverts once the backlog is below the low mark");
    while rcu_core(&Busy) {}
    assert_eq!(pending_callbacks(), 0);
}

#[test]
fn invoking_callbacks_without_a_completed_period_wakes_no_waiter() {
    // A synchronize_rcu waiter waits for its grace period only; a callback
    // batch completing no period must not wake every waiter.
    let _g = guard();
    let log = StdArc::new(Mutex::new(Vec::new()));
    queue_logged(3 * BLIMIT, &log);
    assert!(first_invoking_pass(&Busy));
    let epoch = wait_epoch();
    assert!(rcu_core(&Busy));
    assert!(!rcu_core(&Busy));
    assert_eq!(log.lock().unwrap().len(), 3 * BLIMIT);
    assert_eq!(wait_epoch(), epoch, "callback-only passes must not notify grace-period waiters");
}
