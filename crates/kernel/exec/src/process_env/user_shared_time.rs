//! Time fields of the NT shared page and the order a writer stores them in.
//!
//! Readers sample a three-word time without a lock: `High1Time`, then
//! `LowPart`, then `High2Time`, retrying while the two high words differ. A
//! writer therefore stores `High2Time`, `LowPart`, `High1Time` in that order;
//! any interleaving with a reader either yields the old or the new value or
//! leaves the high words unequal. Ungated so the encoding and the store order
//! are hosted-testable; the frame owner only replays `stores` onto the page.

/// Field offsets within the page, by the published layout.
pub const TICK_COUNT_LOW_DEPRECATED_OFF: usize = 0x000;
pub const TICK_COUNT_MULTIPLIER_OFF: usize = 0x004;
pub const INTERRUPT_TIME_OFF: usize = 0x008;
pub const SYSTEM_TIME_OFF: usize = 0x014;
/// `TickCount` aliases `TickCountQuad` (a reader may take LowPart+High1Time as one u64).
pub const TICK_COUNT_OFF: usize = 0x320;
/// Word offsets within one three-word time record.
pub const LOW_PART: usize = 0x0;
pub const HIGH1_TIME: usize = 0x4;
pub const HIGH2_TIME: usize = 0x8;

/// NT time unit is 100 ns.
pub const NS_PER_NT_UNIT: u64 = 100;
/// Tick count unit is 1 ms.
pub const NS_PER_TICK: u64 = 1_000_000;
/// 100 ns units from 1601-01-01 to 1970-01-01 (369 years, 89 leap days).
pub const NT_EPOCH_TO_UNIX_EPOCH: u64 = 86_400 * (369 * 365 + 89) * (1_000_000_000 / NS_PER_NT_UNIT);
/// Q24 fixed point: `TickCountQuad * multiplier >> 24` stays milliseconds for
/// readers that scale by the multiplier; readers that ignore it read ms directly.
pub const TICK_COUNT_MULTIPLIER: u32 = 1 << 24;

/// One publication of the three clocks, in their page units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedTime {
    /// Time since boot including suspend, 100 ns units.
    pub interrupt: u64,
    /// Wall clock, 100 ns units since 1601-01-01 UTC.
    pub system: u64,
    /// Time since boot including suspend, ms.
    pub tick: u64,
}

impl SharedTime {
    /// Encode boot-time and Unix-epoch realtime nanoseconds. # C: O(1)
    pub fn from_clocks(boot_ns: u64, realtime_ns: u64) -> Self {
        Self {
            interrupt: boot_ns / NS_PER_NT_UNIT,
            system: (realtime_ns / NS_PER_NT_UNIT).saturating_add(NT_EPOCH_TO_UNIX_EPOCH),
            tick: boot_ns / NS_PER_TICK,
        }
    }
}

/// Word stores per publication: three records of three words, plus the deprecated low tick.
pub const STORE_COUNT: usize = 10;

/// Ordered `(page offset, u32 value)` stores for one publication. # C: O(1)
pub fn stores(t: SharedTime) -> [(usize, u32); STORE_COUNT] {
    let r = |off: usize, v: u64| -> [(usize, u32); 3] {
        [(off + HIGH2_TIME, (v >> 32) as u32), (off + LOW_PART, v as u32), (off + HIGH1_TIME, (v >> 32) as u32)]
    };
    let (s, i, k) = (r(SYSTEM_TIME_OFF, t.system), r(INTERRUPT_TIME_OFF, t.interrupt), r(TICK_COUNT_OFF, t.tick));
    [s[0], s[1], s[2], i[0], i[1], i[2], k[0], k[1], k[2], (TICK_COUNT_LOW_DEPRECATED_OFF, t.tick as u32)]
}

/// Static time-related words a page carries from creation. # C: O(1)
pub fn apply_static(page: &mut [u8]) {
    page[TICK_COUNT_MULTIPLIER_OFF..TICK_COUNT_MULTIPLIER_OFF + 4].copy_from_slice(&TICK_COUNT_MULTIPLIER.to_le_bytes());
}

/// Replay one publication onto a page image (initial fill and tests). # C: O(1)
pub fn apply(page: &mut [u8], t: SharedTime) {
    for (off, v) in stores(t) { page[off..off + 4].copy_from_slice(&v.to_le_bytes()); }
}

#[cfg(test)]
#[path = "tests/user_shared_time.rs"]
mod tests;
