use super::qs::{last_tick, tick_is_qs, tick_with, TICK_FROM_USER};
use super::stall::{StallClock, STALL_FIRST_NS, STALL_REPEAT_NS};
use crate::preempt::{HARDIRQ_OFFSET, SOFTIRQ_OFFSET};

#[test]
fn user_mode_tick_is_quiescent_whatever_the_count() {
    assert!(tick_is_qs(true, HARDIRQ_OFFSET));
    assert!(tick_is_qs(true, HARDIRQ_OFFSET + 1));
}

#[test]
fn kernel_tick_is_quiescent_only_with_no_level_held() {
    assert!(tick_is_qs(false, HARDIRQ_OFFSET), "preemptible kernel context");
    assert!(!tick_is_qs(false, HARDIRQ_OFFSET + 1), "preempt-disabled = read side");
    assert!(!tick_is_qs(false, HARDIRQ_OFFSET + SOFTIRQ_OFFSET), "serving softirq");
    assert!(!tick_is_qs(false, 2 * HARDIRQ_OFFSET), "nested hardirq");
}

#[test]
fn stall_clock_warns_once_per_interval_for_one_open_period() {
    let mut c = StallClock::new();
    assert_eq!(c.step(Some(7), 100), None, "first sight starts the clock");
    assert_eq!(c.step(Some(7), 100 + STALL_FIRST_NS - 1), None);
    assert_eq!(c.step(Some(7), 100 + STALL_FIRST_NS), Some(STALL_FIRST_NS));
    assert_eq!(c.step(Some(7), 100 + STALL_FIRST_NS + 1), None, "latched until repeat");
    let again = 100 + STALL_FIRST_NS + STALL_REPEAT_NS;
    assert_eq!(c.step(Some(7), again), Some(again - 100));
}

#[test]
fn stall_clock_restarts_when_the_period_completes() {
    let mut c = StallClock::new();
    c.step(Some(7), 0);
    assert_eq!(c.step(Some(8), STALL_FIRST_NS), None, "a new period is not stalled");
    assert_eq!(c.step(None, 2 * STALL_FIRST_NS), None);
    assert_eq!(c.step(Some(8), 2 * STALL_FIRST_NS), None, "idle between periods resets");
}

#[test]
fn accounting_tick_reports_a_qs_for_a_cpu_that_never_switches() {
    let mut noted = 0;
    for _ in 0..3 { tick_with(5, true, HARDIRQ_OFFSET + 1, || noted += 1); }
    assert_eq!(noted, 3, "every user-mode tick is a quiescent state");
    assert_eq!(last_tick(5), TICK_FROM_USER | (HARDIRQ_OFFSET + 1));
    tick_with(5, false, HARDIRQ_OFFSET + 1, || noted += 1);
    assert_eq!(noted, 3, "a preempt-disabled kernel tick is not");
    assert_eq!(last_tick(5), HARDIRQ_OFFSET + 1);
}

/// Callbacks run only from the RCU softirq: the tick raises `Slot::Rcu` while
/// RCU has work, and the softirq drain invokes the elapsed callback with
/// `in_serving_softirq` set.
#[test]
fn tick_raises_rcu_softirq_and_callbacks_run_in_softirq_context() {
    use core::sync::atomic::{AtomicBool, Ordering};
    static RAN: AtomicBool = AtomicBool::new(false);
    static IN_SOFTIRQ: AtomicBool = AtomicBool::new(false);
    let _hosted = crate::tests::common::hosted_global_test_lock();
    crate::preempt::_test_reset();
    RAN.store(false, Ordering::Release);
    softirq::clear_pending(softirq::Slot::Rcu);
    softirq::set_handler(softirq::Slot::Rcu, super::invoke::rcu_core_si);
    sync::call_rcu(alloc::boxed::Box::new(|| {
        IN_SOFTIRQ.store(crate::preempt::in_serving_softirq(), Ordering::Release);
        RAN.store(true, Ordering::Release);
    }));
    let rcu_bit = 1u32 << softirq::Slot::Rcu as u32;
    super::invoke::clock_irq();
    assert_ne!(softirq::local_pending_bits() & rcu_bit, 0, "tick raised RCU softirq");
    for _ in 0..8 {
        if RAN.load(Ordering::Acquire) { break; }
        crate::rcu_note_qs();
        super::invoke::clock_irq();
        // SAFETY: hosted process context standing in for the IRQ tail; no lock held.
        unsafe { crate::bh::do_softirq(); }
    }
    assert!(RAN.load(Ordering::Acquire), "RCU softirq invoked the callback");
    assert!(IN_SOFTIRQ.load(Ordering::Acquire), "callback ran outside softirq context");
    softirq::clear_handler(softirq::Slot::Rcu);
    crate::preempt::_test_reset();
}

/// `queue_rcu_work`'s hand-off from the RCU softirq: the work runs later on a
/// kworker, in process context, where it may sleep.
#[test]
fn rcu_work_hand_off_runs_on_a_worker_in_process_context() {
    use core::sync::atomic::{AtomicU32, Ordering};
    static COUNT_AT_RUN: AtomicU32 = AtomicU32::new(u32::MAX);
    let _hosted = crate::tests::common::hosted_global_test_lock();
    crate::preempt::_test_reset();
    crate::preempt::preempt_count_add(SOFTIRQ_OFFSET);
    super::invoke::queue_rcu_work_hook(alloc::boxed::Box::new(|| {
        COUNT_AT_RUN.store(crate::preempt::preempt_count(), Ordering::Release);
    }));
    assert_eq!(COUNT_AT_RUN.load(Ordering::Acquire), u32::MAX, "hand-off must not run the work inline");
    crate::preempt::preempt_count_sub(SOFTIRQ_OFFSET);
    // SAFETY: hosted worker control of CPU 0's pool, process context, no lock held.
    unsafe { crate::live::workqueue::drain_hosted(0); }
    assert_eq!(COUNT_AT_RUN.load(Ordering::Acquire), 0, "work ran preemptible, outside softirq");
    crate::preempt::_test_reset();
}
