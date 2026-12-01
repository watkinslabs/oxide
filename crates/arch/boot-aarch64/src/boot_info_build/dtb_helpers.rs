//! DTB and ACPI ranges consumed by the boot-info builder.

use crate::{dtb, selfboot};

/// Every DTB `/memory` entry. # SAFETY: `pa` names a firmware DTB. # C: O(dtb)
pub(super) unsafe fn read_dtb_memory_all(pa: u64, out: &mut [(u64, u64)]) -> usize {
    // SAFETY: caller supplies the firmware pointer; header bounds the result.
    let Some(blob) = (unsafe { dtb_blob(pa) }) else { return 0 };
    dtb::memory_regions(blob, out)
}

/// Every firmware-owned DTB range. # SAFETY: `pa` names a firmware DTB. # C: O(dtb)
pub(super) unsafe fn read_dtb_reserved_all(pa: u64, out: &mut [(u64, u64)]) -> usize {
    // SAFETY: caller supplies the firmware pointer; header bounds the result.
    let Some(blob) = (unsafe { dtb_blob(pa) }) else { return 0 };
    dtb::reserved_regions(blob, out)
}

/// HHDM-mapped complete DTB. # SAFETY: `pa` names its readable header. # C: O(1)
pub(super) unsafe fn dtb_blob(pa: u64) -> Option<&'static [u8]> {
    if pa == 0 { return None; }
    let va = selfboot::ARM_SELFBOOT_HHDM + pa;
    // SAFETY: caller supplies the firmware pointer; prefix supplies the bound.
    let len = unsafe { dtb_totalsize(pa) } as usize;
    if len < dtb::FDT_HEADER_LEN || len > dtb::FDT_MAX_TOTALSIZE { return None; }
    // SAFETY: validated length bounds this retained HHDM mapping.
    Some(unsafe { core::slice::from_raw_parts(va as *const u8, len) })
}

/// First DTB memory range. # SAFETY: `pa` names a firmware DTB. # C: O(dtb)
#[allow(dead_code)]
pub(super) unsafe fn read_dtb_memory(pa: u64) -> Option<(u64, u64)> {
    // SAFETY: caller supplies the firmware pointer; helper validates it.
    unsafe { dtb_blob(pa) }.and_then(dtb::first_memory_region)
}

/// Publish the PL011 input clock. # SAFETY: `pa` names a firmware DTB. # C: O(dtb)
pub(super) unsafe fn publish_pl011_clock(pa: u64) {
    // SAFETY: caller supplies the firmware pointer; helper validates it.
    let Some(blob) = (unsafe { dtb_blob(pa) }) else { return };
    if let Some(hz) = dtb::pl011_clock_hz(blob) { hal_aarch64::pl011::set_uartclk_hz(hz); }
}

/// DTB byte length. # SAFETY: `pa` names an HHDM-mapped 8-byte header. # C: O(1)
pub(super) unsafe fn dtb_totalsize(pa: u64) -> u64 {
    let va = selfboot::ARM_SELFBOOT_HHDM + pa;
    // SAFETY: fn contract guarantees the readable prefix.
    let head = unsafe { core::slice::from_raw_parts(va as *const u8, 8) };
    dtb::totalsize_from_prefix(head).unwrap_or(0) as u64
}
