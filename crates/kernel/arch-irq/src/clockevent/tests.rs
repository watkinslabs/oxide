use super::choose::*;

#[test]
fn hz_matches_the_scheduler_tick() {
    assert_eq!(TICK_NSEC, sched::posix_clock::TICK_NSEC);
}

#[test]
fn deadline_wins_then_calibrated_oneshot_then_periodic() {
    assert_eq!(choose(true, true, 0), Choice { mode: Mode::Deadline, rating: RATING_LAPIC_ARAT, c3stop: false });
    assert_eq!(choose(false, true, 10_000_000).mode, Mode::Oneshot);
    let c = choose(false, false, 10_000_000);
    assert_eq!((c.mode, c.rating, c.c3stop), (Mode::Oneshot, RATING_LAPIC, true));
    // Below 1 MHz the measurement is rejected.
    assert_eq!(choose(false, true, 9_999).mode, Mode::Periodic);
    assert_eq!(choose(false, true, 0).mode, Mode::Periodic);
}

/// Samples for a `bus_hz` LAPIC input over a window the TSC timed as
/// 100 ms but the PM timer saw as `pm_ticks`.
fn samples(bus_hz: u64, pm_ticks: u32) -> (CalSample, CalSample) {
    let counts = (bus_hz / 10 / APIC_DIVISOR as u64) as u32;
    (CalSample { lapic: CAL_PRELOAD, tsc: 1_000, pm: 0x00ff_fff0 },
     CalSample { lapic: CAL_PRELOAD - counts, tsc: 1_000 + 300_000_000, pm: (0x00ff_fff0 + pm_ticks) & 0x00ff_ffff })
}

#[test]
fn calibration_against_an_agreeing_pm_timer() {
    // KVM's 1 GHz LAPIC input: 10,000,000 clocks per 10 ms jiffy.
    let (a, b) = samples(1_000_000_000, 357_954);
    let c = calibrate(a, b, true);
    assert_eq!((c.period, c.pm_referenced, c.tsc_khz), (10_000_000, true, 3_000_000));
    // Without a PM timer the TSC-timed window stands, unreferenced.
    let c = calibrate(a, b, false);
    assert_eq!((c.period, c.pm_referenced), (10_000_000, false));
}

#[test]
fn a_disagreeing_pm_timer_rescales_the_window() {
    // The TSC-timed window really lasted 200 ms (TSC frequency half its
    // assumed value): both the LAPIC and TSC deltas are halved.
    let (a, b) = samples(1_000_000_000, 357_954 * 2);
    let c = calibrate(a, b, true);
    assert_eq!((c.period, c.tsc_khz), (5_000_000, 1_500_000));
    assert_eq!(calibrate_by_pmtimer(0, 7, 9), None);
    assert_eq!(calibrate_by_pmtimer(357_954 + 3_000, 7, 9), Some((7, 9)));
}

#[test]
fn oneshot_counts_scale_and_clamp() {
    let period = 10_000_000; // 625,000 counts per 10 ms at divide-by-16
    assert_eq!(delta_count(TICK_NSEC, period), 625_000);
    assert_eq!(delta_count(1_000, period), 62);
    assert_eq!(delta_count(0, period), MIN_DELTA);
    assert_eq!(delta_count(u64::MAX, period), MAX_DELTA);
}
