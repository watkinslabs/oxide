//! Driver operations a registered RTC supplies, and the capability bits the
//! class reads before calling them.

use super::tm::RtcTime;
use syscall::Errno;

/// `RTC_FEATURE_ALARM`: the device has a usable alarm (and its interrupt).
pub const FEATURE_ALARM: u32 = 0;
/// `RTC_FEATURE_ALARM_RES_MINUTE`: alarm matches whole minutes only.
pub const FEATURE_ALARM_RES_MINUTE: u32 = 1;
/// `RTC_FEATURE_UPDATE_INTERRUPT`: update events may be driven by the alarm.
pub const FEATURE_UPDATE_INTERRUPT: u32 = 4;
/// `RTC_FEATURE_CORRECTION`: the device accepts a rate offset.
pub const FEATURE_CORRECTION: u32 = 5;
/// Every class device starts with these; a driver clears what it lacks.
pub const FEATURES_DEFAULT: u64 = (1 << FEATURE_ALARM) | (1 << FEATURE_UPDATE_INTERRUPT);

/// Periodic rate a class device starts at unless its driver sets one.
pub const DEFAULT_IRQ_FREQ: i32 = 1;

/// Feature bit `bit` of `features`. # C: O(1)
pub const fn has(features: u64, bit: u32) -> bool { features & (1 << bit) != 0 }

/// `struct rtc_wkalrm`: alarm time with its enable and pending flags.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RtcWkalrm { pub enabled: u8, pub pending: u8, pub time: RtcTime }

impl RtcWkalrm {
    /// Alarm with every time field "unknown" (-1), as the core hands it to a
    /// driver's `read_alarm`. # C: O(1)
    pub const fn unknown() -> Self {
        let t = RtcTime { sec: -1, min: -1, hour: -1, mday: -1, mon: -1, year: -1, wday: -1, yday: -1, isdst: -1 };
        Self { enabled: 0, pending: 0, time: t }
    }
}

/// `rtc_class_ops`. `read_time` is mandatory; an absent optional op is the
/// same `EINVAL` the class reports for an op the driver did not provide.
#[derive(Copy, Clone)]
pub struct RtcOps {
    /// Broken-down hardware time; the core applies the validity gate.
    pub read_time: fn() -> Result<RtcTime, Errno>,
    pub set_time: Option<fn(&RtcTime) -> Result<(), Errno>>,
    /// Fill the fields the hardware has; unknown ones stay -1.
    pub read_alarm: Option<fn(&mut RtcWkalrm) -> Result<(), Errno>>,
    pub set_alarm: Option<fn(&RtcWkalrm) -> Result<(), Errno>>,
    pub alarm_irq_enable: Option<fn(bool) -> Result<(), Errno>>,
    /// Driver lines appended to `/proc/driver/rtc`.
    pub proc: Option<fn(&mut dyn core::fmt::Write)>,
}

impl core::fmt::Debug for RtcOps {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str("RtcOps") }
}

/// One registered RTC.
#[derive(Copy, Clone, Debug)]
pub struct RtcDevice {
    /// Bound driver name (`dev_driver_string` of the parent).
    pub driver: &'static str,
    /// Parent device name (`dev_name` of the parent).
    pub parent: &'static str,
    pub ops: RtcOps,
    /// `RTC_FEATURE_*` bitmap, word 0.
    pub features: u64,
    /// Hardware range in Unix seconds; equal bounds = unbounded.
    pub range_min: i64,
    pub range_max: u64,
    /// Periodic-event rate the class device starts at.
    pub irq_freq: i32,
}

impl RtcDevice {
    /// Device with the class default features and no range. # C: O(1)
    pub const fn new(driver: &'static str, parent: &'static str, ops: RtcOps) -> Self {
        Self { driver, parent, ops, features: FEATURES_DEFAULT, range_min: 0, range_max: 0, irq_freq: DEFAULT_IRQ_FREQ }
    }
    /// Builder: initial periodic rate. # C: O(1)
    pub const fn with_irq_freq(mut self, freq: i32) -> Self { self.irq_freq = freq; self }
    /// Builder: clear one feature bit. # C: O(1)
    pub const fn without(mut self, bit: u32) -> Self { self.features &= !(1 << bit); self }
    /// Builder: hardware range. # C: O(1)
    pub const fn with_range(mut self, min: i64, max: u64) -> Self { self.range_min = min; self.range_max = max; self }
    /// Registration-time feature fixups: no `set_alarm` → no alarm feature,
    /// as the class does at register. # C: O(1)
    pub const fn registered_features(&self) -> u64 {
        let mut f = self.features;
        if self.ops.set_alarm.is_none() { f &= !(1 << FEATURE_ALARM); }
        f
    }
}
