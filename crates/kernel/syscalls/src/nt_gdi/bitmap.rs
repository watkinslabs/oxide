//! Process binding for canonical bitmap objects and the brushes that pattern from them.
use super::*;
use ipc::win32_gdi::GdiError;

fn status(error: lifecycle::LifecycleError<GdiError>) -> u64 {
    match error {
        lifecycle::LifecycleError::Canonical(GdiError::NoSuchObject) => STATUS_INVALID_HANDLE,
        lifecycle::LifecycleError::Canonical(_) => STATUS_INVALID_PARAMETER,
        _ => STATUS_INVALID_HANDLE,
    }
}

/// Caller bits are already fetched: usercopy may fault and must not run under
/// the owner lock. # C: O(processes + bitmap bytes)
pub(crate) fn create_bitmap_for_current(width: i32, height: i32, planes: u32, bpp: u32, bits: Option<&[u8]>) -> Result<u32, u64> {
    lifecycle::create_object_for_current(
        |state| state.create_bitmap(width, height, planes, bpp, bits),
        |state, handle| state.delete_bitmap(handle)).map_err(status)
}

/// The brush takes its own copy of the bits, so the source bitmap stays the
/// caller's to delete. # C: O(processes + pattern pixels)
pub(crate) fn create_pattern_brush_for_current(bitmap: u32) -> Result<u32, u64> {
    lifecycle::create_object_for_current(
        |state| state.create_pattern_brush(bitmap),
        |state, handle| state.delete_brush(handle)).map_err(status)
}

/// A DIB pattern brush holding its own copy of the caller's packed DIB; its
/// logical record names that packed DIB. # C: O(processes + pattern bytes)
pub(crate) fn create_dib_pattern_brush_for_current(header: &ipc::win32_gdi::DibHeader, usage: u32, table: &[ipc::win32_gdi::Rgb],
    masks: [u32; 3], bits: &[u8], packed_dib: u64) -> Result<u32, u64> {
    lifecycle::create_object_for_current(
        |state| state.create_dib_pattern_brush(header, usage, table, masks, bits, packed_dib),
        |state, handle| state.delete_brush(handle)).map_err(status)
}

/// A `DIB_PAL_COLORS` pattern brush from its header, palette indices and bits.
/// # C: O(processes + bits)
pub(crate) fn create_pal_dib_pattern_brush_for_current(header: ipc::win32_gdi::DibHeader, indices: &[u16], bits: &[u8],
    packed_dib: u64) -> Result<u32, u64> {
    lifecycle::create_object_for_current(
        |state| state.create_pal_dib_pattern_brush(&header, indices, bits, packed_dib),
        |state, handle| state.delete_brush(handle)).map_err(status)
}

/// A display DC covers the whole virtual screen and is the caller's to delete,
/// unlike the cached window leases GetDC hands out.
/// # C: O(processes + surface pixels)
pub(crate) fn create_display_dc_for_current(width: i32, height: i32, construct: ipc::win32_gdi::DcConstructor) -> Result<u32, u64> {
    lifecycle::create_dc_with_for_current(width, height, construct).map_err(status)
}

/// Duplicate one bitmap for a caller that owns and deletes the copy.
/// # C: O(processes + bitmap bytes)
pub(crate) fn copy_bitmap_for_current(bitmap: u32) -> Result<u32, u64> {
    lifecycle::create_object_for_current(
        |state| state.copy_bitmap(bitmap),
        |state, handle| state.delete_bitmap(handle)).map_err(status)
}

/// Private XRGB copy a bitmap caret inverts with, taken under the lifetime
/// gate so the caller may delete its bitmap afterwards.
/// # C: O(processes + bitmap pixels)
pub(crate) fn caret_image_for_current(handle: u32, max_pixels: usize) -> Option<(i32, i32, Vec<u32>)> {
    let _gate = lifecycle::ClientGate::acquire_current().ok()?;
    let current = sched::live::current()?;
    let entries = GDI.lock();
    let entry = entries.iter().find(|e| e.group.ptr_eq(&Arc::downgrade(&current.thread_group)))?;
    entry.state.caret_image(handle, max_pixels).ok()
}
