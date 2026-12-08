extern crate std;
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

#[test]
fn deadline_cycles_follow_the_device_rate_and_minimum() {
    // 3 GHz TSC: 1 ms is 3,000,000 cycles, a multiple of the divisor.
    assert_eq!(deadline_cycles(1_000_000, 3_000_000), 3_000_000);
    // Below the device minimum the deadline is MIN_DELTA ticks away.
    assert_eq!(deadline_cycles(0, 3_000_000), MIN_DELTA as u64 * TSC_DIVISOR);
    assert_eq!(deadline_cycles(10, 3_000_000), MIN_DELTA as u64 * TSC_DIVISOR);
    // Saturates rather than wrapping the TSC add.
    assert_eq!(deadline_cycles(u64::MAX, u32::MAX), (u64::MAX / TSC_DIVISOR) * TSC_DIVISOR);
    // Generic timer: 25 MHz counter, 1 ms = 25,000 ticks.
    assert_eq!(ns_to_ticks(1_000_000, 25_000_000, MIN_DELTA as u64, u64::MAX), 25_000);
}

/// Every `.rs` file under `dir`, skipping test trees.
fn sources(dir: &std::path::Path, out: &mut std::vec::Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() { if p.file_name().is_some_and(|n| n != "tests" && n != "target") { sources(&p, out); } }
        else if p.extension().is_some_and(|x| x == "rs") && p.file_name().is_some_and(|n| n != "tests.rs") { out.push(p); }
    }
}

/// Files under `crates/` with a line containing every needle, relative to `crates/`.
fn files_naming(needles: &[&str]) -> std::vec::Vec<std::string::String> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut all = std::vec::Vec::new();
    for sub in ["arch", "kernel", "drivers", "shared"] { sources(&root.join(sub), &mut all); }
    let mut hits: std::vec::Vec<_> = all.iter()
        .filter(|p| std::fs::read_to_string(p).is_ok_and(|s| s.lines().any(|l| needles.iter().all(|n| l.contains(n)))))
        .map(|p| p.strip_prefix(&root).unwrap().to_string_lossy().into_owned()).collect();
    hits.sort();
    hits
}

#[test]
fn clockevent_devices_are_the_only_deadline_writers() {
    // The TSC-deadline MSR: numbered once in the MSR table, written only by
    // the LAPIC device (arm + shutdown).
    assert_eq!(files_naming(&["const IA32_TSC_DEADLINE"]), ["arch/hal-x86_64/src/msr.rs"]);
    assert_eq!(files_naming(&["wrmsr", "TSC_DEADLINE"]), ["kernel/arch-irq/src/lapic/timer.rs"]);
    // The generic-timer compare: one register accessor the aarch64
    // clockevent arm calls.
    assert_eq!(files_naming(&["cntv_cval_el0"]), ["arch/hal-aarch64/src/timer.rs"]);
    // No HAL timer trait method arms a device.
    assert!(files_naming(&["fn set_oneshot"]).is_empty());
}
