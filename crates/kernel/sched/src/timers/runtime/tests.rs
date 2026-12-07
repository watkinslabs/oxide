use core::sync::atomic::{AtomicU64, Ordering};

use super::program;

static FAILED_CALLS: AtomicU64 = AtomicU64::new(0);

fn failed_arm(_: u64) -> bool {
    FAILED_CALLS.fetch_add(1, Ordering::Relaxed);
    false
}

fn successful_arm(_: u64) -> bool { true }

#[test]
fn failed_arm_is_retried_instead_of_cached_as_hardware_state() {
    // The deadline programmer is process-global: the deadline timer tests install their own.
    let _serial = crate::tests::common::hosted_global_test_lock();
    let deadline = super::clock::monotonic_now_ns().saturating_add(1_000_000_000);
    FAILED_CALLS.store(0, Ordering::Relaxed);
    super::install_deadline_programmer(failed_arm);

    program(deadline);
    program(deadline);

    assert_eq!(FAILED_CALLS.load(Ordering::Relaxed), 2);

    super::install_deadline_programmer(successful_arm);
    program(deadline);
}

#[test]
fn early_deadlines_and_process_rearms_cannot_charge_or_consume_a_tick() {
    let slot = AtomicU64::new(0);
    let first = super::tick_deadline(&slot, 1);
    assert!(!super::consume_tick(&slot, first - 1));
    assert_eq!(super::tick_deadline(&slot, first + 1), first);
    assert!(super::consume_tick(&slot, first + 1));
    assert!(!super::consume_tick(&slot, first + 1));
    let late = first + 4 * super::ACCOUNTING_TICK_NS;
    assert!(super::consume_tick(&slot, late));
    assert_eq!(super::tick_deadline(&slot, late), late + super::ACCOUNTING_TICK_NS);
}
