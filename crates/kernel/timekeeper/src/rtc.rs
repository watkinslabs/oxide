// RTC device owner: registered real-time clocks in probe order, their driver
// operations, the hctosys device (`rtc0`, the first one registered) and the
// readings derived from it.
//
// Module manifest:
// - `tm`: broken-down `rtc_time`, its validity check and both conversions,
//   pure and ungated.
// - `ops`: driver operations, `rtc_wkalrm`, feature bits.
// - `tests`: calendar conversion, validity, registration order and hctosys.
//
// One owner decides which hardware clock is authoritative: registration order.
// CLOCK_REALTIME is seeded from `rtc0` at boot (hctosys) and system-sleep
// accounting reads the same device; there is no second persistent-clock slot.
// The class interface (character device, sysfs, procfs, alarm timers) lives in
// the `rtc` crate, which reads every device through this registry and is told
// of a late registration and of a device interrupt through the two hooks.

pub mod ops;
pub mod tm;

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use sync::{Spinlock, TaskList};
use syscall::Errno;

pub use ops::{has, RtcDevice, RtcOps, RtcWkalrm, FEATURES_DEFAULT, FEATURE_ALARM,
              FEATURE_ALARM_RES_MINUTE, FEATURE_CORRECTION, FEATURE_UPDATE_INTERRUPT};
pub use tm::{ktime_to_tm, month_days, time64_to_tm, tm_to_ktime, tm_to_time64, valid_tm, year_days, RtcTime};

/// Nanoseconds per second.
const NS_PER_SEC: u64 = 1_000_000_000;
/// hctosys sets the clock to the middle of the second the RTC reports: the RTC
/// counts whole seconds and the true instant lies anywhere inside one.
pub const HCTOSYS_NSEC: u64 = NS_PER_SEC >> 1;
/// Registered devices retained; `rtcN` for N below this.
pub const RTC_MAX: usize = 4;

/// Registered devices in registration order; index N is `rtcN`.
#[derive(Copy, Clone, Debug)]
pub struct RtcRegistry { devs: [Option<RtcDevice>; RTC_MAX], len: usize }

impl RtcRegistry {
    /// # C: O(1)
    pub const fn new() -> Self { Self { devs: [None; RTC_MAX], len: 0 } }

    /// Append `dev`; returns its index N (`rtcN`), `None` when full. Applies
    /// the registration feature fixups. # C: O(1)
    pub fn register(&mut self, mut dev: RtcDevice) -> Option<usize> {
        let slot = self.devs.get_mut(self.len)?;
        dev.features = dev.registered_features();
        *slot = Some(dev);
        self.len += 1;
        Some(self.len - 1)
    }

    /// The hctosys device: `rtc0`. # C: O(1)
    pub fn hctosys_device(&self) -> Option<RtcDevice> { self.devs[0] }

    /// Device `rtcN`. # C: O(1)
    pub fn get(&self, n: usize) -> Option<RtcDevice> { self.devs.get(n).copied().flatten() }

    /// Registered count. # C: O(1)
    pub fn len(&self) -> usize { self.len }

    /// No device registered. # C: O(1)
    pub fn is_empty(&self) -> bool { self.len == 0 }

    /// Replace device `n`'s feature word. # C: O(1)
    pub fn set_features(&mut self, n: usize, features: u64) -> bool {
        match self.devs.get_mut(n).and_then(Option::as_mut) {
            Some(dev) => { dev.features = features; true }
            None => false,
        }
    }
}

impl Default for RtcRegistry { fn default() -> Self { Self::new() } }

/// `__rtc_read_time` against one device: the driver reading, then the
/// validity gate (`EINVAL`). # C: O(device read)
pub fn read_device_time(dev: &RtcDevice) -> Result<RtcTime, Errno> {
    let tm = (dev.ops.read_time)()?;
    if valid_tm(&tm) { Ok(tm) } else { Err(Errno::Einval) }
}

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
/// Last hctosys attempt set the system clock from `rtc0`.
static HCTOSYS_OK: AtomicBool = AtomicBool::new(false);
/// Class publication of a registration made after the class came up; a
/// `fn(usize)` address, 0 = none.
static REGISTER_HOOK: AtomicUsize = AtomicUsize::new(0);
/// Class delivery of a device interrupt (`rtc_update_irq`); read from hard
/// IRQ context, so it is an atomic word rather than a lock.
static IRQ_HOOK: AtomicUsize = AtomicUsize::new(0);

fn hook(slot: &AtomicUsize) -> Option<fn(usize)> {
    let addr = slot.load(Ordering::Acquire);
    // SAFETY: the only nonzero values stored in either slot are `fn(usize)`
    // addresses written by `set_register_hook`/`set_irq_hook`.
    (addr != 0).then(|| unsafe { core::mem::transmute::<usize, fn(usize)>(addr) })
}

/// Register a probed RTC. The first registration becomes `rtc0`.
/// # C: O(1)
/// # Ctx: device probe
pub fn register(dev: RtcDevice) -> Option<usize> {
    let n = RTCS.lock().register(dev)?;
    if let Some(publish) = hook(&REGISTER_HOOK) { publish(n); }
    Some(n)
}

/// Registered device `rtcN`. # C: O(1)
pub fn device(n: usize) -> Option<RtcDevice> { RTCS.lock().get(n) }

/// Registered device count. # C: O(1)
pub fn count() -> usize { RTCS.lock().len() }

/// Set device `n`'s features before the class publishes it (a driver that
/// gained its interrupt after the boot-time registration). # C: O(1)
pub fn set_features(n: usize, features: u64) -> bool { RTCS.lock().set_features(n, features) }

/// `__rtc_read_time` for `rtcN`: `ENODEV` without a device. # C: O(device read)
pub fn read_time(n: usize) -> Result<RtcTime, Errno> {
    let dev = device(n).ok_or(Errno::Enodev)?;
    read_device_time(&dev)
}

/// Install the class publication hook; returns the devices already
/// registered, which the caller publishes itself. # C: O(1)
pub fn set_register_hook(publish: fn(usize)) -> usize {
    REGISTER_HOOK.store(publish as usize, Ordering::Release);
    count()
}

/// Install the class interrupt hook. # C: O(1)
pub fn set_irq_hook(deliver: fn(usize)) { IRQ_HOOK.store(deliver as usize, Ordering::Release); }

/// A device raised its interrupt (`rtc_update_irq`): the class expires its
/// timers in process context. # C: O(1)
/// # Ctx: any, including hard IRQ
pub fn update_irq(n: usize) {
    if let Some(deliver) = hook(&IRQ_HOOK) { deliver(n); }
}

fn read_rtc0_secs() -> Option<i64> { read_time(0).ok().map(|tm| tm_to_time64(&tm)) }

/// hctosys: the CLOCK_REALTIME seed read from `rtc0`, `None` without one.
/// Records the outcome `/sys/class/rtc/rtc0/hctosys` reports.
/// # C: O(device read)
pub fn hctosys_ns() -> Option<u64> {
    let ns = hctosys_ns_from(read_rtc0_secs());
    HCTOSYS_OK.store(ns.is_some(), Ordering::Release);
    ns
}

/// Whether the last hctosys set the system clock from `rtc0`. # C: O(1)
pub fn hctosys_succeeded() -> bool { HCTOSYS_OK.load(Ordering::Acquire) }

/// `rtc0` as absolute Unix nanoseconds for system-sleep accounting.
/// # C: O(device read)
pub fn persistent_clock_ns() -> Option<u64> { persistent_ns_from(read_rtc0_secs()) }

#[cfg(test)]
#[path = "rtc/tests.rs"]
mod tests;
