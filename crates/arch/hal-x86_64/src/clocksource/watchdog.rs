// Clocksource watchdog (`20§12`): the frequency check — every interval,
// read the watchdog, the watched source and the watchdog again; compare
// both elapsed intervals since the previous check — then the inter-CPU
// skew handshake with the next online CPU. Pure: reads and clocks injected.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering::*};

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

/// Remote skew handshake: local and remote alternate counter reads,
/// each comparing its read with the other's last; a step back beyond the
/// counter's safe negative range (`max_raw_delta`) is skew. Five reads
/// per side; each side gives up `SKEW_TIMEOUT_NS` after it entered.
pub const SKEW_MAX_SEQ: u32 = 10;
pub const SKEW_TIMEOUT_NS: u64 = 50_000;
/// Spins between timeout checks.
const SKEW_SPIN_CHECK: u32 = 5000;

/// Handshake result codes (stored in `Skew::result`).
pub const SKEW_OK: u8 = 0;
pub const SKEW_TIMEOUT: u8 = 1;
pub const SKEW_SKEWED: u8 = 2;

/// One remote CPU's handshake state.
pub struct Skew {
    pub seq: AtomicU32,
    pub result: AtomicU8,
    pub ts: [AtomicU64; 2],
    /// Call queued, not yet entered by the remote.
    pub queued: AtomicBool,
    /// Remote inside its half.
    pub inprogress: AtomicU32,
}

impl Skew {
    /// # C: O(1)
    pub const fn new() -> Skew {
        Skew { seq: AtomicU32::new(0), result: AtomicU8::new(SKEW_OK), ts: [AtomicU64::new(0), AtomicU64::new(0)],
               queued: AtomicBool::new(false), inprogress: AtomicU32::new(0) }
    }
    fn fail(&self, r: u8) {
        if self.result.compare_exchange(SKEW_OK, r, AcqRel, Acquire).is_ok() { self.seq.store(SKEW_MAX_SEQ, Release); }
    }
    /// Whether a previous round still occupies this CPU's slot. # C: O(1)
    pub fn busy(&self) -> bool { self.queued.load(Acquire) || self.inprogress.load(Acquire) != 0 }
    /// Arm a round (local CPU, before queuing the remote half). # C: O(1)
    pub fn arm(&self) {
        self.seq.store(0, Relaxed);
        self.result.store(SKEW_OK, Relaxed);
        self.queued.store(true, Release);
    }
}

impl Default for Skew { fn default() -> Self { Skew::new() } }

/// Largest forward delta that is not a step back: 7/8 of the mask.
/// # C: O(1)
pub const fn max_raw_delta(mask: u64) -> u64 { (mask >> 1) + (mask >> 2) + (mask >> 3) }

fn wait_seq(s: &Skew, start: u64, seq: u32, now_ns: &mut dyn FnMut() -> u64) -> bool {
    let mut cnt = 0u32;
    while s.seq.load(Acquire) < seq {
        if s.result.load(Acquire) != SKEW_OK { return false; }
        cnt += 1;
        if cnt == SKEW_SPIN_CHECK {
            if now_ns().wrapping_sub(start) >= SKEW_TIMEOUT_NS { s.fail(SKEW_TIMEOUT); return false; }
            cnt = 0;
        }
        core::hint::spin_loop();
    }
    seq < SKEW_MAX_SEQ
}

/// One side of the handshake: `index` 0 = local (watchdog CPU), 1 =
/// remote. # C: O(SKEW_MAX_SEQ) handoffs, bounded by `SKEW_TIMEOUT_NS`
pub fn skew_half(s: &Skew, index: usize, mask: u64, read: &mut dyn FnMut() -> u64, now_ns: &mut dyn FnMut() -> u64) {
    let start = now_ns();
    let (local, remote) = (index, (index + 1) & 1);
    s.ts[local].store(read(), Release);
    s.seq.fetch_add(1, AcqRel);
    let mut seq = local as u32 + 2;
    while seq < SKEW_MAX_SEQ {
        if !wait_seq(s, start, seq, now_ns) { return; }
        let now = read();
        s.ts[local].store(now, Release);
        let prev = s.ts[remote].load(Acquire);
        if now.wrapping_sub(prev) & mask > max_raw_delta(mask) { s.fail(SKEW_SKEWED); return; }
        s.seq.fetch_add(1, AcqRel);
        seq += 2;
    }
}

/// Remote half, entered from the call: releases the queued slot first.
/// # C: as `skew_half`
pub fn skew_remote(s: &Skew, mask: u64, read: &mut dyn FnMut() -> u64, now_ns: &mut dyn FnMut() -> u64) {
    s.queued.store(false, Release);
    s.inprogress.fetch_add(1, AcqRel);
    skew_half(s, 1, mask, read, now_ns);
    s.inprogress.fetch_sub(1, AcqRel);
}

/// Next CPU set in `online` after `after`, wrapping to the first. # C: O(words)
pub fn next_cpu_wrap(online: &[u64], after: u32) -> Option<u32> {
    let n = online.len() as u32 * 64;
    (1..=n).map(|i| (after + i) % n).find(|&c| online[(c / 64) as usize] & (1 << (c % 64)) != 0)
}
