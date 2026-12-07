//! Per-CRTC vblank counter and timestamps for a display with no hardware
//! vblank interrupt, driven by the mode's frame duration (`47§11`).
//!
//! While a CRTC is on, a vblank happens every `framedur_ns` after the enable
//! instant; the count advances by one per vblank and each count's timestamp is
//! the instant it happened. Enabling bumps the count by one so a client never
//! sees the same count before and after a modeset; disabling freezes the count
//! and timestamp of the last vblank that happened. Pure arithmetic: the caller
//! supplies `now`.

use crate::{DrmModeModeinfo, DRM_MODE_FLAG_INTERLACE};

const NS_PER_MS: u64 = 1_000_000;

/// Frame duration of `mode` in nanoseconds: `htotal * vtotal` pixels at the
/// dot clock (kHz), halved for an interlaced mode's fields; 0 when the mode has
/// no dot clock. # C: O(1)
pub fn framedur_ns(mode: &DrmModeModeinfo) -> u64 {
    if mode.clock == 0 { return 0; }
    let frame = mode.htotal as u64 * mode.vtotal as u64;
    let dur = frame * NS_PER_MS / mode.clock as u64;
    if mode.flags & DRM_MODE_FLAG_INTERLACE != 0 { dur / 2 } else { dur }
}

/// Window behind the current count inside which a target counts as reached;
/// a target further behind is treated as not yet reached.
pub const PASSED_WINDOW: u64 = 1 << 23;

/// True once count `seq` has reached target `req`: `seq - req` (wrapping)
/// within [`PASSED_WINDOW`]. # C: O(1)
pub fn passed(seq: u64, req: u64) -> bool { seq.wrapping_sub(req) <= PASSED_WINDOW }

/// Instant a not-yet-reached target arrives: only a target ahead of the
/// current count ever arrives. # C: O(1)
pub fn arrival(c: &Clock, seq: u64, req: u64) -> Option<u64> {
    if req > seq { c.time_of(req) } else { None }
}

/// The 64-bit sequence whose low 32 bits are `narrow` and which lies within
/// 2^31 of `near` — how a 32-bit absolute request names a 64-bit count. # C: O(1)
pub fn widen_32_to_64(narrow: u32, near: u64) -> u64 {
    near.wrapping_add(narrow.wrapping_sub(near as u32) as i32 as i64 as u64)
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Clock {
    pub enabled:     bool,
    /// Count at `epoch_ns` (enabled) or the frozen count (disabled).
    pub base:        u64,
    pub epoch_ns:    u64,
    pub framedur_ns: u64,
    /// Timestamp of `base` while disabled.
    pub frozen_ns:   u64,
}

impl Clock {
    /// Most recent vblank count and its timestamp at `now`. # C: O(1)
    pub fn count_and_time(&self, now: u64) -> (u64, u64) {
        if !self.enabled || self.framedur_ns == 0 { return (self.base, self.frozen_ns); }
        let n = now.saturating_sub(self.epoch_ns) / self.framedur_ns;
        (self.base + n, self.epoch_ns + n * self.framedur_ns)
    }

    /// Instant count `seq` happens (or happened); `None` while disabled.
    /// # C: O(1)
    pub fn time_of(&self, seq: u64) -> Option<u64> {
        if !self.enabled || self.framedur_ns == 0 { return None; }
        Some(self.epoch_ns + seq.saturating_sub(self.base) * self.framedur_ns)
    }

    /// Switch the counter on at `now` with the mode's frame duration. A frame
    /// duration of 0 leaves the CRTC without a vblank source. # C: O(1)
    pub fn on(&mut self, now: u64, framedur_ns: u64) {
        let (count, _) = self.count_and_time(now);
        *self = Clock { enabled: framedur_ns != 0, base: count + 1, epoch_ns: now, framedur_ns, frozen_ns: now };
    }

    /// Freeze the counter at the last vblank before `now`. # C: O(1)
    pub fn off(&mut self, now: u64) {
        let (count, time) = self.count_and_time(now);
        *self = Clock { enabled: false, base: count, epoch_ns: 0, framedur_ns: self.framedur_ns, frozen_ns: time };
    }
}
