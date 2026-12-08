// Registration checks for the platform counters (`20§12`). Pure: counter
// reads and delays are injected.

/// HPET tick period bounds, femtoseconds (10 GHz .. 10 MHz).
pub const HPET_MIN_PERIOD_FS: u32 = 100_000;
pub const HPET_MAX_PERIOD_FS: u32 = 100_000_000;
const FS_PER_SEC: u64 = 1_000_000_000_000_000;
/// TSC cycles an HPET is given to show it counts.
pub const HPET_COUNTING_TSC_CYCLES: u64 = 200_000;
/// PM timer: rounds of read checks, reads per round.
pub const PM_MONOTONICITY_CHECKS: u32 = 10;
pub const PM_READ_CHECKS: u32 = 10_000;
/// A PM timer read below this after a larger one is a wrap, not a step back.
const PM_WRAP_WINDOW: u64 = 0xfff;
/// Delay unit between PM check rounds, microseconds.
pub const PM_ROUND_DELAY_US: u32 = 100;

/// HPET counter rate for a GCAP period, or `None` when out of range.
/// # C: O(1)
pub fn hpet_hz(period_fs: u32) -> Option<u64> {
    if !(HPET_MIN_PERIOD_FS..=HPET_MAX_PERIOD_FS).contains(&period_fs) { return None; }
    Some(FS_PER_SEC / period_fs as u64)
}

/// PM timer consistency: in every round the counter must move within
/// `PM_READ_CHECKS` reads, and only forward or across its wrap.
/// `delay_us(n)` waits `n` microseconds. # C: O(rounds × reads)
pub fn pm_consistent(mut read: impl FnMut() -> u64, mut delay_us: impl FnMut(u32)) -> bool {
    for j in 0..PM_MONOTONICITY_CHECKS {
        delay_us(PM_ROUND_DELAY_US * j);
        let v1 = read();
        let mut moved = false;
        for _ in 0..PM_READ_CHECKS {
            let v2 = read();
            if v2 == v1 { continue; }
            if v2 > v1 || v2 < PM_WRAP_WINDOW { moved = true; break; }
            return false;
        }
        if !moved { return false; }
    }
    true
}
