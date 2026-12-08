// Cold-pool jitter generation: calibration and the credit schedule.

use super::*;
use crate::pool::reset_seeded_for_test;
use crate::pool::tests::exclusive;
use crate::POOL_READY_BITS;

/// Oxide's tick rate; `HZ / 15` bounds the expiries one bit may cost.
const HZ: u64 = 100;

/// A counter that advances by `step` every `every` reads.
fn counter(every: u64, step: u64) -> impl FnMut() -> u64 {
    let mut n = 0u64;
    move || { n += 1; (n / every) * step }
}

#[test]
fn a_counter_that_moves_every_read_costs_one_expiry_per_bit() {
    assert_eq!(samples_per_bit(counter(1, 7), HZ), Some(1));
}

#[test]
fn a_counter_that_moves_every_fourth_read_costs_four() {
    assert_eq!(samples_per_bit(counter(4, 1), HZ), Some(4));
}

#[test]
fn a_frozen_counter_is_not_an_entropy_source() {
    assert_eq!(samples_per_bit(|| 42, HZ), None);
}

#[test]
fn a_cold_pool_is_ready_after_one_expiry_per_credited_bit() {
    let _g = exclusive();
    reset_seeded_for_test();
    let mut ticks = 0u32;
    let end = try_to_generate_entropy(counter(1, 3), HZ, || {
        ticks += 1;
        if ticks > 4 * POOL_READY_BITS { Tick::Interrupted } else { Tick::Expired }
    });
    assert_eq!(end, Generated::Ready);
    assert_eq!(ticks, POOL_READY_BITS);
    assert!(crate::is_initialized());
}

#[test]
fn a_signal_ends_the_run_with_the_pool_still_cold() {
    let _g = exclusive();
    reset_seeded_for_test();
    let mut ticks = 0u32;
    let end = try_to_generate_entropy(counter(1, 3), HZ, || {
        ticks += 1;
        if ticks == 10 { Tick::Interrupted } else { Tick::Expired }
    });
    assert_eq!(end, Generated::Interrupted);
    assert!(!crate::is_initialized());
}

#[test]
fn the_pool_is_ready_only_at_the_ready_threshold() {
    let _g = exclusive();
    reset_seeded_for_test();
    credit_init_bits(POOL_READY_BITS - 1);
    assert!(!crate::is_initialized());
    credit_init_bits(1);
    assert!(crate::is_initialized());
}
