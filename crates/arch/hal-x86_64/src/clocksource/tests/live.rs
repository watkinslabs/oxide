extern crate std;

use crate::clocksource::hw::FAKE;
use crate::clocksource::live::reset_for_test;
use crate::clocksource::rating::Cs;
use crate::clocksource::watchdog::INTERVAL_NS;
use crate::clocksource::*;
use core::sync::atomic::Ordering::Relaxed;

const TSC_KHZ: u32 = 1_000_000;
const HPET_HZ: u64 = 100_000_000;

fn setup(must_verify: bool) -> std::sync::MutexGuard<'static, ()> {
    let g = super::time_lock();
    reset_for_test();
    crate::clocksource::tsc::set_khz(TSC_KHZ);
    // SAFETY: hosted; the HPET and PM reads come from the injected counters.
    unsafe { register_hpet(0, HPET_HZ); register_acpi_pm(0); }
    register_tsc(must_verify);
    g
}

/// Advance every fake counter by `ns`, the TSC by `ns * tsc_ppk / 1000`.
fn advance(ns: u64, tsc_ppk: u64) {
    FAKE[0].fetch_add(ns * tsc_ppk / 1000, Relaxed);
    FAKE[1].fetch_add(ns / 10, Relaxed);
    FAKE[2].fetch_add(ns * 3_579_545 / 1_000_000_000, Relaxed);
}

#[test]
fn a_skewed_tsc_is_demoted_to_hpet_and_time_continues() {
    let _g = setup(true);
    select();
    assert_eq!(current(), Cs::Tsc);
    advance(1_000_000_000, 1000);
    let mut now = monotonic_ns();
    assert_eq!(now, 1_000_000_000);
    tick(now, &[1], &mut |_| false);
    for _ in 0..4 { advance(INTERVAL_NS, 1000); now = monotonic_ns(); tick(now, &[1], &mut |_| false); }
    assert!(!is_unstable(Cs::Tsc), "an agreeing TSC was demoted");
    // 10% fast TSC (stopped-and-resynced or wrong-rate counter).
    advance(INTERVAL_NS, 1100);
    let before = monotonic_ns();
    tick(before, &[1], &mut |_| false);
    assert!(is_unstable(Cs::Tsc));
    assert_eq!(current(), Cs::Hpet);
    assert!(monotonic_ns() >= before, "switch went backwards");
    advance(10_000_000, 1000);
    assert_eq!(monotonic_ns(), before + 10_000_000);
    reset_for_test();
}

#[test]
fn an_unwatched_tsc_is_never_checked() {
    let _g = setup(false);
    select();
    tick(0, &[1], &mut |_| false);
    for _ in 0..4 { advance(INTERVAL_NS, 500); let n = monotonic_ns(); tick(n, &[1], &mut |_| false); }
    assert_eq!((current(), is_unstable(Cs::Tsc)), (Cs::Tsc, false));
    reset_for_test();
}

#[test]
fn a_narrow_counter_is_accumulated_across_its_wrap() {
    let _g = super::time_lock();
    reset_for_test();
    crate::clocksource::tsc::set_khz(TSC_KHZ);
    // SAFETY: hosted; the PM reads come from the injected counter.
    unsafe { register_acpi_pm(0); }
    register_tsc(false);
    mark_tsc_unstable(b"test");
    select();
    assert_eq!(current(), Cs::AcpiPm);
    let (start, pm0) = (monotonic_ns(), FAKE[2].load(Relaxed));
    // 20 s of 10 ms ticks: the 24-bit PM timer wraps about four times.
    for _ in 0..2000 { advance(10_000_000, 1000); let n = monotonic_ns(); tick(n, &[1], &mut |_| false); }
    let expect = (FAKE[2].load(Relaxed) - pm0) * 1_000_000_000 / 3_579_545;
    let elapsed = monotonic_ns() - start;
    assert!(elapsed.abs_diff(expect) < 1_000 && expect > 19_999_000_000, "elapsed {elapsed} expect {expect}");
    reset_for_test();
}
