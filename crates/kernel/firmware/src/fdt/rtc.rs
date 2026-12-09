//! `rtc-pl031`: the ARM PrimeCell PL031 RTC described by the retained tree.
//!
//! The retained device tree selects one enabled MMIO resource. Production
//! maps that resource exactly once and retains the owned mapping here; the
//! device registers with the RTC owner (`timekeeper::rtc`).

use core::sync::atomic::{AtomicU64, Ordering};

const RTC_DR: u64 = 0x00;
/// Driver name.
pub const NAME: &str = "rtc-pl031";

/// Published register VA. Zero means no admitted/mapped PL031.
static RTC_BASE_VA: AtomicU64 = AtomicU64::new(0);

#[cfg(target_arch = "aarch64")]
use sync::{Spinlock, TaskList};
#[cfg(target_arch = "aarch64")]
static RTC_MAPPING: Spinlock<Option<mmio_map::Mapping>, TaskList> = Spinlock::new(None);

#[inline]
fn read_dr(read: impl FnOnce() -> u32) -> i64 { i64::from(read()) }

/// Discover and map the retained tree's first enabled `arm,pl031` resource.
/// Idempotent: the mapping is created once and remains owned for kernel life.
/// # C: O(struct_block_size + mapped pages)
/// # Ctx: boot CPU, MMU and PMM initialized
#[cfg(target_arch = "aarch64")]
pub fn init() -> bool {
    if RTC_BASE_VA.load(Ordering::Acquire) != 0 { return true; }
    let Some(resource) = super::blob().and_then(::fdt::pl031_rtc) else { return false; };
    let page = hal::PAGE_SIZE_BYTES;
    let page_base = resource.base_pa & !(page - 1);
    let offset = resource.base_pa.checked_sub(page_base).unwrap_or(0);
    // Only RTC_DR is consumed. Do not let a hostile resource length reserve an
    // unbounded kernel-VA span merely because the first register is valid.
    let mapped_bytes = offset.checked_add(core::mem::size_of::<u32>() as u64);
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

/// Probe: the retained tree's PL031, mapped, as an RTC device.
/// # C: O(struct_block_size + mapped pages)
pub fn probe() -> Option<timekeeper::rtc::RtcDevice> {
    init().then_some(timekeeper::rtc::RtcDevice { name: NAME, read_time })
}

/// Unix seconds from PL031 `RTC_DR`. # C: O(1)
pub fn read_time() -> Option<i64> {
    let base = RTC_BASE_VA.load(Ordering::Acquire);
    if base == 0 { return None; }
    let address = base.checked_add(RTC_DR)? as *const u32;
    // SAFETY: `init` publishes only after retaining the live device mapping;
    // RTC_DR is a naturally aligned read-only 32-bit PL031 register.
    Some(read_dr(|| unsafe { core::ptr::read_volatile(address) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtc_dr_is_unix_seconds() {
        assert_eq!(read_dr(|| 1_700_000_001), 1_700_000_001);
        assert_eq!(read_dr(|| u32::MAX), i64::from(u32::MAX), "unsigned counter");
    }

    #[test]
    fn absent_mapping_has_no_reading_and_no_device() {
        assert_eq!(read_time(), None);
        assert!(probe().is_none());
    }
}
