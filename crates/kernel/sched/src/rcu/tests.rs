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
