//! Process binding for bitmap, DIB, palette and blit work; usercopy stays
//! outside the owner lock and every raster decision belongs to the owner.
use super::*;
use ipc::win32_gdi::{GdiError, GdiManager, Rgb, SharedDcColors};

fn status(error: lifecycle::LifecycleError<GdiError>) -> u64 {
    match error {
        lifecycle::LifecycleError::Canonical(GdiError::NoSuchObject) => STATUS_INVALID_HANDLE,
        lifecycle::LifecycleError::Canonical(_) => STATUS_INVALID_PARAMETER,
        _ => STATUS_INVALID_HANDLE,
    }
}

/// Run one owner action against the current process's canonical objects. # C: O(processes)
pub(crate) fn with_gdi<R>(action: impl FnOnce(&mut GdiManager) -> Result<R, GdiError>) -> Result<R, u64> {
    brush::with_owner(action)
}

/// What one raster operation reads from a device context: its colours, its
/// stretch mode, and the MM_TEXT translation that moves the logical
/// coordinates it names onto the device.
#[derive(Clone, Copy)]
pub(crate) struct RasterDc { pub colors: SharedDcColors, pub mode: u32, pub origin: (i64, i64) }

/// A bound client owns these in shared memory, so they are read there and
/// never mirrored in the owner; a record whose window or viewport origin moved
/// is admitted under that translation, as a fill on it is. An unbound process
/// falls back to the owner's own attributes. # C: O(processes + DCs)
pub(crate) fn raster_dc(dc: u64) -> Result<RasterDc, u64> {
    let (_, binding) = text::snapshot_binding(dc)?;
    let handle = u32::try_from(dc).map_err(|_| STATUS_INVALID_HANDLE)?;
    let Some(binding) = binding else {
        return Ok(RasterDc { colors: owner_colors(handle)?, mode: ipc::win32_gdi::BLACKONWHITE, origin: (0, 0) });
    };
    let bytes = binding.read_text_attr(handle).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let attrs = syscall::nt_gdi_client::decode_raster(&bytes, handle).map_err(|_| STATUS_INVALID_PARAMETER)?;
    Ok(RasterDc { colors: SharedDcColors { brush: attrs.brush, text: attrs.text.foreground,
        background: attrs.text.background, background_mode: attrs.text.background_mode,
        brush_origin: syscall::nt_gdi_client::brush_origin(&bytes) },
        mode: attrs.stretch_mode, origin: attrs.origin })
}

/// Owner-held colours for a process whose client is not bound yet. # C: O(processes + DCs)
pub(crate) fn owner_colors(dc: u32) -> Result<SharedDcColors, u64> {
    with_gdi(|state| {
        let text = state.text_state(dc)?;
        let brush = state.dc_brush_color(dc)?;
        // An unbound client has no attribute page to record a brush origin in.
        Ok(SharedDcColors { brush, text: text.attributes.foreground, background: text.attributes.background,
            background_mode: text.attributes.background_mode, brush_origin: (0, 0) })
    })
}

/// # C: O(processes + width*height)
/// A context that selected a DIB section yields another section, which the
/// process maps like any section it creates. # C: O(processes + width*height)
pub(crate) fn create_compatible_bitmap_for_current(dc: u32, width: i32, height: i32, planes: u32, bpp: u32) -> Result<u32, u64> {
    let handle = lifecycle::create_object_for_current(
        |state| state.create_compatible_bitmap(dc, width, height, planes, bpp),
        |state, handle| state.delete_bitmap(handle)).map_err(status)?;
    if let Err(error) = super::publish_section_view_current(handle) {
        let _ = lifecycle::delete_object_for_current(handle);
        return Err(error);
    }
    Ok(handle)
}

/// The header, colour table and masks are already fetched: usercopy may fault
/// and must not run under the owner lock. # C: O(processes + width*height)
pub(crate) fn create_dib_section_for_current(header: ipc::win32_gdi::DibHeader, usage: u32, table: &[Rgb], masks: [u32; 3]) -> Result<u32, u64> {
    lifecycle::create_object_for_current(
        |state| state.create_dib_section(header, usage, table, masks),
        |state, handle| state.delete_bitmap(handle)).map_err(status)
}

/// A DIB section whose bits are the caller's section `run` from `offset`.
/// # C: O(processes + width*height)
pub(crate) fn create_dib_section_over_for_current(header: ipc::win32_gdi::DibHeader, usage: u32, table: &[Rgb], masks: [u32; 3],
    run: alloc::sync::Arc<ipc::section_run::SectionRun>, handle: u64, offset: u32) -> Result<u32, u64> {
    lifecycle::create_object_for_current(
        |state| state.create_dib_section_over(header, usage, table, masks, run, handle, offset),
        |state, handle| state.delete_bitmap(handle)).map_err(status)
}

/// # C: O(processes)
pub(crate) fn create_hatch_brush_for_current(style: u32, color: u32) -> Result<u32, u64> {
    lifecycle::create_object_for_current(
        |state| state.create_hatch_brush(style, color),
        |state, handle| state.delete_brush(handle)).map_err(status)
}

/// # C: O(processes + entries)
pub(crate) fn create_palette_for_current(version: u16, entries: &[ipc::win32_gdi::PaletteEntry]) -> Result<u32, u64> {
    lifecycle::create_object_for_current(
        |state| state.create_palette(version, entries),
        |state, handle| state.delete_palette(handle)).map_err(status)
}

/// # C: O(processes + entries)
pub(crate) fn create_halftone_palette_for_current() -> Result<u32, u64> {
    lifecycle::create_object_for_current(
        |state| state.create_halftone_palette(),
        |state, handle| state.delete_palette(handle)).map_err(status)
}

/// Selection can retire a handle that was deleted while selected, so the
/// client projection drops it in the same transaction. # C: O(processes + DCs + bitmaps)
pub(crate) fn select_bitmap_for_current(dc: u64, bitmap: u64) -> Result<u32, u64> {
    let gate = lifecycle::ClientGate::acquire_current().map_err(|_| STATUS_INVALID_HANDLE)?;
    let (_, binding) = text::snapshot_binding(dc)?;
    let dc = u32::try_from(dc).map_err(|_| STATUS_INVALID_HANDLE)?;
    let bitmap = u32::try_from(bitmap).map_err(|_| STATUS_INVALID_HANDLE)?;
    let (previous, live) = with_gdi(|state| {
        let previous = state.select_bitmap(dc, bitmap)?;
        Ok((previous, previous == 0 || state.contains_object(previous)))
    })?;
    // Deselecting a deleted section frees it; its mapping goes with it.
    super::reap_section_views_current();
    if !live {
        if let Some(binding) = binding { binding.delete_handle(&gate, previous).map_err(|_| STATUS_INVALID_PARAMETER)?; }
    }
    Ok(previous)
}
