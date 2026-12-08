// LAPIC and generic-timer clockevent decisions (`20§12`, `21§12`): which
// LAPIC mode the tick device runs in, its rating, the calibration arithmetic,
// and the one-shot count or deadline cycles for a delta. Pure; the hardware
// programming lives in `x86` and the aarch64 `deadline` arm.

/// Tick rate the LAPIC period is counted in (scheduler `TICK_NSEC` = 10 ms).
pub const HZ: u32 = 100;
pub const TICK_NSEC: u64 = 1_000_000_000 / HZ as u64;
/// LAPIC timer input divider in every non-deadline mode.
pub const APIC_DIVISOR: u32 = 16;
/// Divide-configuration register value selecting divide-by-16.
pub const TDCR_DIV_16: u32 = 0b0011;
/// Divide-configuration bits: divider code (bits 0,1,3) plus the timer
/// base bit (2), replaced together.
pub const TDCR_DIV_MASK: u32 = 0b1111;
/// Calibration window: a tenth of a second of jiffies.
pub const LAPIC_CAL_LOOPS: u32 = HZ / 10;
/// Calibration preload: counts cannot underflow within the window.
pub const CAL_PRELOAD: u32 = u32::MAX / APIC_DIVISOR;
/// One-shot count bounds.
pub const MIN_DELTA: u32 = 0xf;
pub const MAX_DELTA: u32 = 0x7fff_ffff;
pub const RATING_LAPIC: u16 = 100;
/// With an always-running APIC timer the LAPIC is preferred over any
/// per-CPU HPET channel.
pub const RATING_LAPIC_ARAT: u16 = 150;
/// Uncalibrated periodic count: only when no LAPIC period could be measured
/// (no reference clock) or a deadline-mode transition failed.
pub const UNCALIBRATED_PERIOD_COUNT: u32 = 1_000_000;
pub const PMTMR_TICKS_PER_SEC: u64 = 3_579_545;
/// PM timer wrap (24-bit counter).
pub const ACPI_PM_OVRRUN: u32 = 1 << 24;

/// LAPIC timer mode serving as this system's tick device.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    /// Not chosen yet (before time init): programming is a no-op.
    None = 0,
    /// TSC-deadline compare (`lapic-deadline`).
    Deadline = 1,
    /// Calibrated one-shot count (`lapic`).
    Oneshot = 2,
    /// Uncalibrated periodic tick: no LAPIC period could be measured.
    Periodic = 3,
}

impl Mode {
    /// # C: O(1)
    pub const fn from_u8(v: u8) -> Mode { match v { 1 => Mode::Deadline, 2 => Mode::Oneshot, 3 => Mode::Periodic, _ => Mode::None } }
    /// # C: O(1)
    pub const fn name(self) -> &'static str {
        match self { Mode::Deadline => "lapic-deadline", Mode::Oneshot => "lapic", Mode::Periodic => "lapic-periodic", Mode::None => "none" }
    }
}

/// The chosen device.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    pub mode: Mode,
    pub rating: u16,
    /// Timer stops in deep C-states (no ARAT): such states need a broadcast
    /// device.
    pub c3stop: bool,
}

/// Whether a measured period is usable (at least 1 MHz input). # C: O(1)
pub const fn period_valid(period: u32) -> bool { period >= 1_000_000 / HZ }

/// Tick device choice from the CPU features and the LAPIC period
/// (0 = unknown). # C: O(1)
pub fn choose(tsc_deadline: bool, arat: bool, period: u32) -> Choice {
    let rating = if arat { RATING_LAPIC_ARAT } else { RATING_LAPIC };
    let mode = if tsc_deadline { Mode::Deadline } else if period_valid(period) { Mode::Oneshot } else { Mode::Periodic };
    Choice { mode, rating, c3stop: !arat }
}

/// Counter readings at the first and last calibration jiffy.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CalSample { pub lapic: u32, pub tsc: u64, pub pm: u32 }

/// Calibration result.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Calibration {
    /// LAPIC input clocks per jiffy.
    pub period: u32,
    /// The PM timer confirmed or corrected the window.
    pub pm_referenced: bool,
    /// TSC kHz over the (possibly corrected) window.
    pub tsc_khz: u64,
}

/// PM-timer check of a nominal 100 ms window: within 1% the measurement
/// stands; otherwise both deltas are rescaled to the PM-timer duration.
/// `None` = no PM timer reading. # C: O(1)
pub fn calibrate_by_pmtimer(deltapm: u32, delta: u64, deltatsc: u64) -> Option<(u64, u64)> {
    if deltapm == 0 { return None; }
    let pm_100ms = PMTMR_TICKS_PER_SEC / 10;
    let thresh = pm_100ms / 100;
    let d = deltapm as u64;
    if d > pm_100ms - thresh && d < pm_100ms + thresh { return Some((delta, deltatsc)); }
    Some((delta * pm_100ms / d, deltatsc * pm_100ms / d))
}

/// LAPIC period from two samples `LAPIC_CAL_LOOPS` jiffies apart. The LAPIC
/// counts down at input/`APIC_DIVISOR`. # C: O(1)
pub fn calibrate(s1: CalSample, s2: CalSample, pm_present: bool) -> Calibration {
    let mut delta = s1.lapic.wrapping_sub(s2.lapic) as u64;
    let mut deltatsc = s2.tsc.wrapping_sub(s1.tsc);
    let mut pm2 = s2.pm;
    if pm2 < s1.pm { pm2 = pm2.wrapping_add(ACPI_PM_OVRRUN); }
    let deltapm = if pm_present { pm2.wrapping_sub(s1.pm) } else { 0 };
    let pm_referenced = match calibrate_by_pmtimer(deltapm, delta, deltatsc) {
        Some((d, t)) => { delta = d; deltatsc = t; true }
        None => false,
    };
    let period = (delta * APIC_DIVISOR as u64 / LAPIC_CAL_LOOPS as u64).min(u32::MAX as u64) as u32;
    Calibration { period, pm_referenced, tsc_khz: deltatsc * HZ as u64 / (1000 * LAPIC_CAL_LOOPS as u64) }
}

/// One-shot initial count for `delta_ns` at `period` input clocks per jiffy,
/// clamped to the device's count range. # C: O(1)
pub fn delta_count(delta_ns: u64, period: u32) -> u32 {
    let per_jiffy = (period / APIC_DIVISOR) as u128;
    let n = delta_ns as u128 * per_jiffy / TICK_NSEC as u128;
    n.clamp(MIN_DELTA as u128, MAX_DELTA as u128) as u32
}

/// TSC cycles per tick of the deadline device: it runs at `tsc_khz * 1000 /
/// TSC_DIVISOR` Hz with the one-shot minimum of `MIN_DELTA` ticks.
pub const TSC_DIVISOR: u64 = 8;
const NS_PER_SEC: u128 = 1_000_000_000;

/// Device ticks for `delta_ns` at `hz`, clamped to `[min, max]`. # C: O(1)
pub fn ns_to_ticks(delta_ns: u64, hz: u64, min: u64, max: u64) -> u64 {
    (delta_ns as u128 * hz as u128 / NS_PER_SEC).clamp(min as u128, max as u128) as u64
}

/// TSC cycles to add to the current TSC for a `delta_ns` deadline. # C: O(1)
pub fn deadline_cycles(delta_ns: u64, tsc_khz: u32) -> u64 {
    let hz = tsc_khz as u64 * (1000 / TSC_DIVISOR);
    ns_to_ticks(delta_ns, hz, MIN_DELTA as u64, u64::MAX / TSC_DIVISOR) * TSC_DIVISOR
}
