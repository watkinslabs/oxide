//! Class device table: one class state per registered RTC, published once
//! the device owner (`timekeeper::rtc`) registered it, and the deferred-work
//! entry points the platform services call back into.

extern crate alloc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use sync::{Spinlock, TaskList};
use syscall::Errno;
use timekeeper::rtc::{has, RtcDevice, FEATURE_ALARM, RTC_MAX};

use crate::platform::ENV;
use crate::state::ClassState;

static SLOTS: [Spinlock<Option<ClassState>, TaskList>; RTC_MAX] = [const { Spinlock::new(None) }; RTC_MAX];
/// Character major of the class region; 0 before `init`.
static MAJOR: AtomicU32 = AtomicU32::new(0);
/// `/proc/driver/rtc` publisher installed by procfs (`fn()` address).
static PROC_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Run `f` on device `id`'s class state and identity under the class lock.
/// `ENODEV` for an unpublished device. # C: O(f)
pub fn with<R>(id: usize, f: impl FnOnce(&mut ClassState, &RtcDevice) -> Result<R, Errno>) -> Result<R, Errno> {
    let dev = timekeeper::rtc::device(id).ok_or(Errno::Enodev)?;
    let mut g = SLOTS.get(id).ok_or(Errno::Enodev)?.lock();
    let st = g.as_mut().ok_or(Errno::Enodev)?;
    f(st, &dev)
}

/// `rtc_dev_open` for minor `id`: a minor with no class device is `ENXIO`,
/// as an open of a number no character device answers. # C: O(1)
pub fn open(id: usize) -> Result<(), Errno> {
    if SLOTS.get(id).map_or(true, |s| s.lock().is_none()) { return Err(Errno::Enxio); }
    with(id, |st, _| crate::dev::open(st))
}

/// Published device ids. # C: O(RTC_MAX)
pub fn ids() -> Vec<usize> { (0..RTC_MAX).filter(|i| SLOTS[*i].lock().is_some()).collect() }

/// `rtcN` → N. # C: O(len)
pub fn id_of(name: &str) -> Option<usize> {
    let n: usize = name.strip_prefix(crate::uapi::CLASS_NAME)?.parse().ok()?;
    SLOTS.get(n)?.lock().is_some().then_some(n)
}

/// `(major, minor)` of device `id`. # C: O(1)
pub fn devt(id: usize) -> Option<(u32, u32)> {
    let major = MAJOR.load(Ordering::Acquire);
    (major != 0).then_some((major, id as u32))
}

/// Record the dynamically allocated major. # C: O(1)
#[cfg_attr(not(target_os = "oxide-kernel"), allow(dead_code))]
pub(crate) fn set_major(major: u32) { MAJOR.store(major, Ordering::Release); }

fn proc_hook() -> Option<fn()> {
    let a = PROC_HOOK.load(Ordering::Acquire);
    // SAFETY: only `set_proc_publisher` stores a nonzero value, a `fn()`.
    (a != 0).then(|| unsafe { core::mem::transmute::<usize, fn()>(a) })
}

/// Install the `/proc/driver/rtc` publisher; runs now if `rtc0` is already
/// published. # C: O(1)
pub fn set_proc_publisher(f: fn()) {
    PROC_HOOK.store(f as usize, Ordering::Release);
    if SLOTS[0].lock().is_some() { f(); }
}

/// Bring up class state for `rtcN`: adopt an alarm already set in the
/// hardware, then publish the node, the model device and (for `rtc0`) the
/// proc file. Idempotent. # C: O(device reads)
pub fn publish(id: usize) {
    let Some(dev) = timekeeper::rtc::device(id) else { return; };
    let Some(slot) = SLOTS.get(id) else { return; };
    let mut st = ClassState::new(id, dev.irq_freq);
    if has(dev.features, FEATURE_ALARM) {
        if let Ok(a) = crate::alarm_read::hw_read_alarm(&dev) {
            let _ = crate::interface::initialize_alarm(&mut st, &dev, &a);
        }
    }
    {
        let mut g = slot.lock();
        if g.is_some() { return; }
        *g = Some(st);
    }
    crate::platform::publish(id, &dev);
    if id == 0 { if let Some(f) = proc_hook() { f(); } }
}

/// Timer-queue expiry (`irqwork`). # C: O(device I/O)
pub fn run_irqwork(id: usize) { let _ = with(id, |st, dev| { crate::interface::do_work(st, dev, &ENV); Ok(()) }); }

/// One update-emulation poll. # C: O(device read)
pub fn run_uie_task(id: usize, gen: u32) { let _ = with(id, |st, dev| { crate::uie::task(st, dev, &ENV, gen); Ok(()) }); }

/// Update-emulation re-poll timer. # C: O(1)
pub fn run_uie_timer(id: usize, gen: u32) { let _ = with(id, |st, _| { crate::uie::timer(st, &ENV, gen); Ok(()) }); }

/// Periodic expiry; the next deadline to arm, if still running. # C: O(1)
pub fn run_pie(id: usize, gen: u32, now_ns: u64) -> Option<u64> {
    with(id, |st, _| Ok(crate::interface::pie_fire(st, &ENV, gen, now_ns))).ok().flatten()
}

/// Bring the class up: the character region, the interrupt and late
/// registration hooks, then every device already registered.
/// # C: O(devices · device reads)
pub fn init() {
    crate::platform::init();
    timekeeper::rtc::set_irq_hook(crate::platform::irq);
    let n = timekeeper::rtc::set_register_hook(publish);
    for id in 0..n { publish(id); }
}

/// sysfs: attribute files of `rtcN`. # C: O(1)
pub fn sysfs_attrs(id: usize) -> Option<Vec<(&'static str, u16)>> {
    with(id, |_, dev| Ok(crate::attrs::list(dev))).ok()
}

/// sysfs: render one attribute. # C: O(device read)
pub fn sysfs_show(id: usize, attr: &str) -> Result<Vec<u8>, Errno> {
    let hctosys = timekeeper::rtc::hctosys_succeeded();
    let devt = devt(id);
    with(id, |st, dev| crate::attrs::show(st, dev, attr, hctosys, devt))
}

/// sysfs: one attribute write. # C: O(device I/O)
pub fn sysfs_store(id: usize, attr: &str, buf: &[u8]) -> Result<usize, Errno> {
    with(id, |st, dev| crate::attrs::store(st, dev, &ENV, attr, buf))
}

/// uevent body of `rtcN`: its node numbers and name. # C: O(1)
pub fn uevent_env(id: usize) -> Option<Vec<alloc::string::String>> {
    let (ma, mi) = devt(id)?;
    with(id, |_, _| Ok(())).ok()?;
    Some(alloc::vec![alloc::format!("MAJOR={ma}"), alloc::format!("MINOR={mi}"),
                     alloc::format!("DEVNAME={}{id}", crate::uapi::CLASS_NAME)])
}
