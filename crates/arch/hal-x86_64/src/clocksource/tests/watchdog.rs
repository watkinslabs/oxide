use crate::clocksource::rating::*;
use crate::clocksource::watchdog::*;

const TSC_HZ: u64 = 3_000_000_000;
const HPET_HZ: u64 = 100_000_000;

fn tsc() -> Desc { Desc::tsc(TSC_HZ, true) }

/// Run one check with the TSC advancing `tsc_ns` while the HPET advances
/// `wd_ns` since the previous check; the read-around window is `seq` HPET
/// cycles.
fn step(st: &mut WdState, now: &mut (u64, u64), wd_ns: u64, tsc_ns: u64, seq: u64) -> WdResult {
    now.0 += wd_ns * HPET_HZ / 1_000_000_000;
    now.1 += tsc_ns * (TSC_HZ / 1_000_000_000);
    let (w, c) = *now;
    check(st, &tsc(), &Desc::hpet(HPET_HZ), false, || (w, c, w + seq))
}

#[test]
fn first_round_resets_then_agreement_passes() {
    let (mut st, mut now) = (WdState::default(), (1_000, 5_000));
    assert_eq!(step(&mut st, &mut now, 0, 0, 1), WdResult::Reset);
    assert_eq!(step(&mut st, &mut now, INTERVAL_NS, INTERVAL_NS, 1), WdResult::Success);
    // 3000 ppm fast TSC is inside the 4000 ppm allowance of an uncalibrated TSC.
    assert_eq!(step(&mut st, &mut now, INTERVAL_NS, INTERVAL_NS + INTERVAL_NS * 3 / 1000, 1), WdResult::Success);
}

#[test]
fn skew_beyond_allowance_is_reported() {
    let (mut st, mut now) = (WdState::default(), (0, 0));
    step(&mut st, &mut now, 0, 0, 1);
    // 1% slow TSC (a stopped-in-idle or throttled counter) fails.
    match step(&mut st, &mut now, INTERVAL_NS, INTERVAL_NS * 99 / 100, 1) {
        WdResult::Skewed { wd_ns, cs_ns } => { assert_eq!(wd_ns, INTERVAL_NS); assert_eq!(cs_ns, INTERVAL_NS * 99 / 100); }
        r => panic!("expected skew, got {r:?}"),
    }
}

#[test]
fn calibrated_pair_uses_500ppm() {
    let mut cs = tsc();
    cs.calibrated = true;
    let wd = Desc::hpet(HPET_HZ);
    let mut st = WdState::default();
    let ticks = INTERVAL_NS * HPET_HZ / 1_000_000_000;
    let tsc_1000ppm = INTERVAL_NS * 3 + INTERVAL_NS * 3 / 1000;
    check(&mut st, &cs, &wd, false, || (0, 0, 1));
    assert!(matches!(check(&mut st, &cs, &wd, false, || (ticks, tsc_1000ppm, ticks + 1)), WdResult::Skewed { .. }));
}

#[test]
fn slow_readout_retries_then_times_out() {
    let mut st = WdState { armed: true, wd_last: 0, cs_last: 0 };
    let slow = READOUT_MAX_NS * HPET_HZ / 1_000_000_000 + 1;
    let mut calls = 0;
    let r = check(&mut st, &tsc(), &Desc::hpet(HPET_HZ), false, || { calls += 1; (10, 10, 10 + slow) });
    assert_eq!((r, calls, st.armed), (WdResult::Timeout, FREQ_RETRIES, false));
}

#[test]
fn reset_request_and_overlong_interval_store_without_comparing() {
    let (mut st, mut now) = (WdState::default(), (0, 0));
    step(&mut st, &mut now, 0, 0, 1);
    let (w, c) = (now.0 + 1, now.1 + 999_999_999);
    assert_eq!(check(&mut st, &tsc(), &Desc::hpet(HPET_HZ), true, || (w, c, w)), WdResult::Reset);
    // PM timer: 3 s exceeds half its 24-bit range (~2.34 s).
    let pm = Desc::acpi_pm();
    let mut st = WdState { armed: true, wd_last: 0, cs_last: 0 };
    let pm3s = 3 * PMTMR_HZ & MASK_ACPI_PM;
    assert_eq!(check(&mut st, &tsc(), &pm, false, || (pm3s, 9_000_000_000, pm3s)), WdResult::Reset);
}

#[test]
fn selection_by_rating_and_watchdog_choice() {
    let all = [Some(tsc()), Some(Desc::hpet(HPET_HZ)), Some(Desc::acpi_pm())];
    assert_eq!(best(&all, 0), Some(Cs::Tsc));
    assert_eq!(best(&all, Cs::Tsc.bit()), Some(Cs::Hpet));
    assert_eq!(best(&all, Cs::Tsc.bit() | Cs::Hpet.bit()), Some(Cs::AcpiPm));
    assert_eq!(best(&[Some(tsc()), None, Some(Desc::acpi_pm())], Cs::Tsc.bit()), Some(Cs::AcpiPm));
    assert_eq!(watchdog(&all), Some(Cs::Hpet));
    assert_eq!(watchdog(&[Some(tsc()), None, None]), None);
    assert_eq!(watchdog(&[Some(Desc::tsc(TSC_HZ, false)), None, Some(Desc::acpi_pm())]), Some(Cs::Tsc));
}

#[test]
fn tsc_trust_rules() {
    let invariant = TscTrust { constant: true, nonstop: true, tsc_adjust: true, packages: 1, ..TscTrust::default() };
    assert!(!tsc_must_verify(invariant));
    assert!(tsc_must_verify(TscTrust { tsc_adjust: false, ..invariant }));
    assert!(tsc_must_verify(TscTrust { packages: 8, ..invariant }));
    assert!(!tsc_must_verify(TscTrust { reliable: true, ..TscTrust::default() }));
    assert!(tsc_must_verify(TscTrust { nonstop: false, ..invariant }));
    assert!(!tsc_unsynchronized(TscTrust { packages: 1, ..TscTrust::default() }));
    assert!(tsc_unsynchronized(TscTrust { packages: 2, ..TscTrust::default() }));
    assert!(!tsc_unsynchronized(TscTrust { packages: 2, intel: true, ..TscTrust::default() }));
    assert!(!tsc_unsynchronized(TscTrust { packages: 2, constant: true, ..TscTrust::default() }));
}
