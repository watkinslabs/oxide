// Clocksource watchdog frequency check (`20§12`): every interval, read the
// watchdog, the watched source and the watchdog again; compare both elapsed
// intervals since the previous check. Pure: the triple read is injected.

use super::rating::Desc;

/// Check cadence.
pub const INTERVAL_NS: u64 = 500_000_000;
/// Longest acceptable watchdog read-around window.
pub const READOUT_MAX_NS: u64 = 50_000;
/// Attempts at a read-around window within `READOUT_MAX_NS`.
pub const FREQ_RETRIES: usize = 3;
/// Allowed skew as a shift of the interval: 500 ppm when both sources
/// are hardware-constant frequencies, 4000 ppm otherwise.
pub const SHIFT_500PPM: u32 = 11;
pub const SHIFT_4000PPM: u32 = 8;

/// Outcome of one check.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WdResult {
    Success,
    /// No read-around window within `READOUT_MAX_NS`; references dropped.
    Timeout,
    /// First round, a reset request or an over-long interval: references
    /// stored, nothing compared.
    Reset,
    /// Interval disagreement beyond the allowance: the source is unstable.
    Skewed { wd_ns: u64, cs_ns: u64 },
}

/// Reference readings carried between checks.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct WdState { pub armed: bool, pub wd_last: u64, pub cs_last: u64 }

/// One check of `cs` against `wd`. `read` returns `(wd0, cs, wd1)` taken
/// back to back with interrupts masked. # C: O(FREQ_RETRIES)
pub fn check(st: &mut WdState, cs: &Desc, wd: &Desc, reset_pending: bool,
             mut read: impl FnMut() -> (u64, u64, u64)) -> WdResult
{
    let shift = if cs.calibrated && wd.calibrated { SHIFT_500PPM } else { SHIFT_4000PPM };
    for _ in 0..FREQ_RETRIES {
        let (wd0, cs_now, wd1) = read();
        let wd_seq = wd.cyc2ns(wd0, wd1);
        if wd_seq > READOUT_MAX_NS { continue; }
        let (wd_last, cs_last) = (st.wd_last, st.cs_last);
        st.wd_last = wd0;
        st.cs_last = cs_now;
        if !st.armed || reset_pending { st.armed = true; return WdResult::Reset; }
        let wd_ns = wd.cyc2ns(wd_last, wd0);
        let cs_ns = cs.cyc2ns(cs_last, cs_now);
        let max = wd_ns.max(cs_ns);
        if max > cs.max_idle_ns() || max > wd.max_idle_ns() { return WdResult::Reset; }
        if wd_ns.abs_diff(cs_ns) < (max >> shift) + wd_seq { return WdResult::Success; }
        return WdResult::Skewed { wd_ns, cs_ns };
    }
    st.armed = false;
    WdResult::Timeout
}
