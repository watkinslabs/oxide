// RTC class owner: registered real-time clocks in probe order, the hctosys
// device (`rtc0`, the first one registered) and the readings derived from it.
//
// Module manifest:
// - `tm`: broken-down `rtc_time`, its validity check and conversion to Unix
//   seconds, pure and ungated.
// - `tests`: calendar conversion, validity, registration order and hctosys.
//
// One owner decides which hardware clock is authoritative: registration order.
// CLOCK_REALTIME is seeded from `rtc0` at boot (hctosys) and system-sleep
// accounting reads the same device; there is no second persistent-clock slot.

pub mod tm;

use sync::{Spinlock, TaskList};

pub use tm::{month_days, tm_to_time64, valid_tm, year_days, RtcTime};

/// Nanoseconds per second.
const NS_PER_SEC: u64 = 1_000_000_000;
/// hctosys sets the clock to the middle of the second the RTC reports: the RTC
/// counts whole seconds and the true instant lies anywhere inside one.
pub const HCTOSYS_NSEC: u64 = NS_PER_SEC >> 1;
/// Registered devices retained; `rtcN` for N below this.
pub const RTC_MAX: usize = 4;

/// Read one device as Unix seconds; `None` = the read failed or the device
/// reported an invalid time.
pub type ReadTime = fn() -> Option<i64>;

/// One registered RTC.
#[derive(Copy, Clone, Debug)]
pub struct RtcDevice {
    /// Driver name, as `/sys/class/rtc/rtcN/name` would report it.
    pub name: &'static str,
    pub read_time: ReadTime,
}

/// Registered devices in registration order; index N is `rtcN`.
#[derive(Copy, Clone, Debug)]
pub struct RtcRegistry { devs: [Option<RtcDevice>; RTC_MAX], len: usize }

impl RtcRegistry {
    /// # C: O(1)
    pub const fn new() -> Self { Self { devs: [None; RTC_MAX], len: 0 } }

    /// Append `dev`; returns its index N (`rtcN`), `None` when full.
    /// # C: O(1)
    pub fn register(&mut self, dev: RtcDevice) -> Option<usize> {
        let slot = self.devs.get_mut(self.len)?;
        *slot = Some(dev);
        self.len += 1;
        Some(self.len - 1)
    }

    /// The hctosys device: `rtc0`. # C: O(1)
    pub fn hctosys_device(&self) -> Option<RtcDevice> { self.devs[0] }

    /// Device `rtcN`. # C: O(1)
    pub fn get(&self, n: usize) -> Option<RtcDevice> { self.devs.get(n).copied().flatten() }
}

impl Default for RtcRegistry { fn default() -> Self { Self::new() } }

/// CLOCK_REALTIME value hctosys installs for an RTC reading of `secs`:
/// mid-second, refused before the epoch. # C: O(1)
pub fn hctosys_ns_from(secs: Option<i64>) -> Option<u64> {
    let secs = u64::try_from(secs?).ok()?;
    secs.checked_mul(NS_PER_SEC)?.checked_add(HCTOSYS_NSEC)
}

/// Persistent-clock reading (sleep accounting) for an RTC reading of `secs`.
/// # C: O(1)
pub fn persistent_ns_from(secs: Option<i64>) -> Option<u64> {
    u64::try_from(secs?).ok()?.checked_mul(NS_PER_SEC)
}

static RTCS: Spinlock<RtcRegistry, TaskList> = Spinlock::new(RtcRegistry::new());

/// Register a probed RTC. The first registration becomes `rtc0`.
/// # C: O(1)
/// # Ctx: boot CPU, device probe
pub fn register(dev: RtcDevice) -> Option<usize> { RTCS.lock().register(dev) }

/// Registered device `rtcN`. # C: O(1)
pub fn device(n: usize) -> Option<RtcDevice> { RTCS.lock().get(n) }

fn read_rtc0() -> Option<i64> {
    let dev = RTCS.lock().hctosys_device()?;
    (dev.read_time)()
}

/// hctosys: the CLOCK_REALTIME seed read from `rtc0`, `None` without one.
/// # C: O(device read)
pub fn hctosys_ns() -> Option<u64> { hctosys_ns_from(read_rtc0()) }

/// `rtc0` as absolute Unix nanoseconds for system-sleep accounting.
/// # C: O(device read)
pub fn persistent_clock_ns() -> Option<u64> { persistent_ns_from(read_rtc0()) }

#[cfg(test)]
#[path = "rtc/tests.rs"]
mod tests;
