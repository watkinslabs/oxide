//! The one system-wide NT shared page: a refcounted kernel frame seeded from
//! `user_shared_data::page_bytes` at boot, mapped read-only into every NT
//! process as `VmaBacking::KernelFrame` (each PTE holds its own frame
//! reference; the kernel keeps the allocation reference forever), and
//! refreshed from the BSP timer tick by replaying `user_shared_time::stores`.
#![cfg(target_os = "oxide-kernel")]

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::user_shared_data::{page_bytes, USER_SHARED_DATA_BYTES};
use super::user_shared_time::{apply, stores, SharedTime};

/// PA of the shared frame; 0 until `init` publishes it.
static PA: AtomicU64 = AtomicU64::new(0);

/// Allocate and seed the frame. Idempotent.
/// # Safety: boot path; PMM, heap and HHDM up; single CPU.
/// # C: O(page bytes)
pub unsafe fn init(boot_ns: u64, realtime_ns: u64) {
    if PA.load(Ordering::Acquire) != 0 { return; }
    let Ok(mut image) = page_bytes() else { return };
    apply(&mut image, SharedTime::from_clocks(boot_ns, realtime_ns));
    let Some(pa) = pmm::setup::alloc_object_frame() else { return };
    let va = pmm::user_as::hhdm_offset() + pa;
    // SAFETY: init owns the just-allocated frame `pa` exclusively; its HHDM alias spans one full page and `image` is exactly USER_SHARED_DATA_BYTES.
    unsafe { core::ptr::copy_nonoverlapping(image.as_ptr(), va as *mut u8, USER_SHARED_DATA_BYTES); }
    PA.store(pa, Ordering::Release);
}

/// PA of the shared frame (0 before `init`). # C: O(1)
pub fn pa() -> u64 { PA.load(Ordering::Acquire) }

/// Publish the clocks into the live frame in reader-safe order.
/// # Ctx: BSP timer tick (single writer) # C: O(1)
pub fn publish_time(boot_ns: u64, realtime_ns: u64) {
    let pa = PA.load(Ordering::Acquire);
    if pa == 0 { return; }
    let base = pmm::user_as::hhdm_offset() + pa;
    for (off, v) in stores(SharedTime::from_clocks(boot_ns, realtime_ns)) {
        // SAFETY: `PA` names the kernel-owned shared frame, never freed after init; `off` is a 4-aligned in-page field offset from `stores`.
        let word = unsafe { &*((base + off as u64) as *const AtomicU32) };
        word.store(v, Ordering::Release);
    }
}
