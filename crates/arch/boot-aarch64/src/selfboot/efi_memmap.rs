//! Retained ACPI-reclaim pool and descriptor format for PMM and kexec.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Physical address of the retained copy; 0 = nothing retained.
#[no_mangle]
static SB_EFI_MAP_PA: AtomicU64 = AtomicU64::new(0);
/// Bytes in the retained firmware map.
#[no_mangle]
static SB_EFI_MAP_SIZE: AtomicU32 = AtomicU32::new(0);
/// Bytes per descriptor, as the firmware reported it.
static DESC_SIZE: AtomicU32 = AtomicU32::new(0);
/// Descriptor layout version, as the firmware reported it.
static DESC_VER: AtomicU32 = AtomicU32::new(0);

/// Record one complete firmware map. Its ACPI-reclaim pool remains reserved
/// across kexec. Runtime regions' virtual addresses are assigned by the stub
/// (`efi_memmap_edit::assign_virtmap`) before this map is handed on.
pub(super) fn retain(dst: *mut u8, size: u32, stride: u32, version: u32) {
    SB_EFI_MAP_SIZE.store(size, Ordering::Release);
    DESC_SIZE.store(stride, Ordering::Release);
    DESC_VER.store(version, Ordering::Release);
    SB_EFI_MAP_PA.store(dst as u64, Ordering::Release);
}

/// The retained map as `(pa, size, desc_size, desc_ver)`, or `None` when this
/// boot retained none.
/// # C: O(1)
pub fn retained() -> Option<(u64, u32, u32, u32)> {
    let pa = SB_EFI_MAP_PA.load(Ordering::Acquire);
    let size = SB_EFI_MAP_SIZE.load(Ordering::Acquire);
    if pa == 0 || size == 0 { return None; }
    Some((pa, size, DESC_SIZE.load(Ordering::Acquire), DESC_VER.load(Ordering::Acquire)))
}
