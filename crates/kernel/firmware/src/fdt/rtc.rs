//! `rtc-pl031`: the ARM PrimeCell PL031 RTC described by the retained tree.
//!
//! The retained device tree selects one enabled MMIO resource. Production
//! maps that resource exactly once and retains the owned mapping here; the
//! device registers with the RTC owner (`timekeeper::rtc`). The counter is
//! Unix seconds; the match register raises the alarm interrupt, so the alarm
//! feature exists only once that interrupt is attached.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use syscall::Errno;
use timekeeper::rtc::{time64_to_tm, tm_to_time64, RtcDevice, RtcOps, RtcTime, RtcWkalrm, FEATURE_ALARM};

/// Data read register: the running counter.
const RTC_DR: u64 = 0x00;
/// Match register: the alarm compare value.
const RTC_MR: u64 = 0x04;
/// Load register: written to set the counter.
const RTC_LR: u64 = 0x08;
/// Control register.
const RTC_CR: u64 = 0x0c;
/// Interrupt mask set/clear.
const RTC_IMSC: u64 = 0x10;
/// Raw interrupt status.
const RTC_RIS: u64 = 0x14;
/// Masked interrupt status.
const RTC_MIS: u64 = 0x18;
/// Interrupt clear.
const RTC_ICR: u64 = 0x1c;
/// Bytes covering every consumed register.
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
const RTC_WINDOW: u64 = RTC_ICR + 4;
/// `RTC_CR` counter enable.
const RTC_CR_EN: u32 = 1 << 0;
/// Alarm interrupt bit in IMSC/RIS/MIS/ICR.
const RTC_BIT_AI: u32 = 1 << 0;
/// Counter range: the 32-bit register.
const RANGE_MAX: u64 = u32::MAX as u64;
/// Driver name.
pub const NAME: &str = "rtc-pl031";
/// Parent device name on QEMU `virt` (`<unit-address>.pl031`).
pub const PARENT: &str = "9010000.pl031";

/// Published register VA. Zero means no admitted/mapped PL031.
static RTC_BASE_VA: AtomicU64 = AtomicU64::new(0);
/// `rtcN` index of the registered PL031, `usize::MAX` before registration.
static RTC_INDEX: AtomicUsize = AtomicUsize::new(usize::MAX);

#[cfg(target_arch = "aarch64")]
use sync::{Spinlock, TaskList};
#[cfg(target_arch = "aarch64")]
static RTC_MAPPING: Spinlock<Option<mmio_map::Mapping>, TaskList> = Spinlock::new(None);

/// Discover and map the retained tree's first enabled `arm,pl031` resource.
/// Idempotent: the mapping is created once and remains owned for kernel life.
/// # C: O(struct_block_size + mapped pages)
/// # Ctx: boot CPU, MMU and PMM initialized
#[cfg(target_arch = "aarch64")]
pub fn init() -> bool {
    if RTC_BASE_VA.load(Ordering::Acquire) != 0 { return true; }
    let Some(resource) = super::blob().and_then(::fdt::pl031_rtc) else { return false; };
    if resource.size < RTC_WINDOW { return false; }
    let page = hal::PAGE_SIZE_BYTES;
    let page_base = resource.base_pa & !(page - 1);
    let offset = resource.base_pa.checked_sub(page_base).unwrap_or(0);
    // Only the registers through RTC_ICR are consumed. Do not let a hostile
    // resource length reserve an unbounded kernel-VA span.
    let mapped_bytes = offset.checked_add(RTC_WINDOW);
    let pages = mapped_bytes.and_then(|bytes| bytes.checked_add(page - 1))
        .and_then(|bytes| bytes.checked_div(page)).unwrap_or(0);
    if pages == 0 { return false; }
    let mut owner = RTC_MAPPING.lock();
    if RTC_BASE_VA.load(Ordering::Acquire) != 0 { return true; }
    // SAFETY: the enabled DT node admitted this non-RAM device range; this
    // module is its sole mapper and retains the returned owner indefinitely.
    let mapping = unsafe { mmio_map::map_owned(page_base, pages) };
    let Some(base_va) = mapping.base_va().checked_add(offset).filter(|va| *va != 0) else {
        return false;
    };
    *owner = Some(mapping);
    RTC_BASE_VA.store(base_va, Ordering::Release);
    true
}

/// Hosted/non-ARM builds have no PL031 transport. # C: O(1)
#[cfg(not(target_arch = "aarch64"))]
pub fn init() -> bool { false }

fn reg(off: u64) -> Option<*mut u32> {
    let base = RTC_BASE_VA.load(Ordering::Acquire);
    if base == 0 { return None; }
    Some(base.checked_add(off)? as *mut u32)
}

fn readl(off: u64) -> Result<u32, Errno> {
    let p = reg(off).ok_or(Errno::Enodev)?;
    // SAFETY: `init` publishes only after retaining the live device mapping
    // covering RTC_WINDOW; every offset here is an aligned 32-bit register.
    Ok(unsafe { core::ptr::read_volatile(p) })
}

fn writel(off: u64, v: u32) -> Result<(), Errno> {
    let p = reg(off).ok_or(Errno::Enodev)?;
    // SAFETY: as `readl`; PL031 registers accept 32-bit writes.
    unsafe { core::ptr::write_volatile(p, v); }
    Ok(())
}

/// Counter value → reading. # C: O(1)
pub fn counter_to_tm(dr: u32) -> RtcTime { time64_to_tm(i64::from(dr)) }

/// Reading → counter value, truncated to the 32-bit register. # C: O(1)
pub fn tm_to_counter(tm: &RtcTime) -> u32 { tm_to_time64(tm) as u32 }

/// Unix seconds from PL031 `RTC_DR`. # C: O(1)
fn read_time() -> Result<RtcTime, Errno> { Ok(counter_to_tm(readl(RTC_DR)?)) }

fn set_time(tm: &RtcTime) -> Result<(), Errno> { writel(RTC_LR, tm_to_counter(tm)) }

fn alarm_irq_enable(enabled: bool) -> Result<(), Errno> {
    writel(RTC_ICR, RTC_BIT_AI)?;
    let imsc = readl(RTC_IMSC)?;
    writel(RTC_IMSC, if enabled { imsc | RTC_BIT_AI } else { imsc & !RTC_BIT_AI })
}

fn read_alarm(alarm: &mut RtcWkalrm) -> Result<(), Errno> {
    alarm.time = counter_to_tm(readl(RTC_MR)?);
    alarm.pending = u8::from(readl(RTC_RIS)? & RTC_BIT_AI != 0);
    alarm.enabled = u8::from(readl(RTC_IMSC)? & RTC_BIT_AI != 0);
    Ok(())
}

fn set_alarm(alarm: &RtcWkalrm) -> Result<(), Errno> {
    writel(RTC_MR, tm_to_counter(&alarm.time))?;
    alarm_irq_enable(alarm.enabled != 0)
}

/// `rtc-pl031` operations.
pub const OPS: RtcOps = RtcOps {
    read_time, set_time: Some(set_time), read_alarm: Some(read_alarm), set_alarm: Some(set_alarm),
    alarm_irq_enable: Some(alarm_irq_enable), proc: None,
};

/// Probe: the retained tree's PL031, mapped and counting, as an RTC device.
/// The alarm feature waits for [`attach_irq`].
/// # C: O(struct_block_size + mapped pages)
pub fn probe() -> Option<RtcDevice> {
    if !init() { return None; }
    let cr = readl(RTC_CR).ok()?;
    writel(RTC_CR, cr | RTC_CR_EN).ok()?;
    Some(RtcDevice::new(NAME, PARENT, OPS).without(FEATURE_ALARM).with_range(0, RANGE_MAX))
}

/// Record the `rtcN` index the probe registered as. # C: O(1)
pub fn set_index(n: usize) { RTC_INDEX.store(n, Ordering::Release); }

/// GIC INTID and level-sensitivity of the registered PL031's interrupt.
/// # C: O(struct_block_size)
pub fn irq_intid() -> Option<(u32, bool)> {
    if RTC_INDEX.load(Ordering::Acquire) == usize::MAX { return None; }
    super::blob().and_then(::fdt::pl031_rtc)?.interrupts.and_then(::fdt::gic_intid)
}

/// The interrupt is routed: the alarm feature becomes available, with the
/// alarm masked and any stale match cleared. # C: O(1)
pub fn attach_irq() -> bool {
    let n = RTC_INDEX.load(Ordering::Acquire);
    let Some(dev) = timekeeper::rtc::device(n) else { return false; };
    if alarm_irq_enable(false).is_err() { return false; }
    timekeeper::rtc::set_features(n, dev.features | (1 << FEATURE_ALARM))
}

/// Alarm interrupt: acknowledge and report to the RTC owner.
/// # C: O(1)
/// # Ctx: hard IRQ
pub fn interrupt() -> bool {
    let Ok(mis) = readl(RTC_MIS) else { return false; };
    if mis & RTC_BIT_AI == 0 { return false; }
    let _ = writel(RTC_ICR, RTC_BIT_AI);
    timekeeper::rtc::update_irq(RTC_INDEX.load(Ordering::Acquire));
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_is_unix_seconds_both_ways() {
        let tm = counter_to_tm(1_700_000_001);
        assert_eq!(tm_to_time64(&tm), 1_700_000_001);
        assert_eq!(tm_to_counter(&tm), 1_700_000_001);
        assert_eq!(tm_to_time64(&counter_to_tm(u32::MAX)), i64::from(u32::MAX), "unsigned counter");
        assert_eq!(tm_to_counter(&time64_to_tm(i64::from(u32::MAX) + 2)), 1, "writel truncates");
    }

    #[test]
    fn absent_mapping_has_no_reading_and_no_device() {
        assert_eq!(read_time(), Err(Errno::Enodev));
        assert!(probe().is_none());
        assert!(!interrupt());
    }
}
