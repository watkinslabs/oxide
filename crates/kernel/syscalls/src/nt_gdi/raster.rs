//! Process binding for bitmap, DIB, palette and blit work; usercopy stays
//! outside the owner lock and every raster decision belongs to the owner.
use super::*;
use ipc::win32_gdi::{GdiError, GdiManager, PageAttr, RasterMap, Rgb, SharedDcColors};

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

/// Colours, stretch mode and device mapping for one raster operation.
#[derive(Clone, Copy)]
pub(crate) struct RasterDc { pub colors: SharedDcColors, pub mode: u32, pub rop: u16, pub map: RasterMap }

/// Import the client page from the same snapshot as the colours. The world
/// transform and visible bounds belong to the canonical DC. # C: O(processes + DCs)
pub(crate) fn raster_dc(dc: u64) -> Result<RasterDc, u64> {
    let (_, binding) = text::snapshot_binding(dc)?;
    let handle = u32::try_from(dc).map_err(|_| STATUS_INVALID_HANDLE)?;
    let attr = with_gdi(|state| state.dc_attr(handle))?;
    let Some(binding) = binding else {
        return Ok(RasterDc { rop: attr.page.rop_mode as u16, colors: owner_colors(handle)?, mode: ipc::win32_gdi::BLACKONWHITE, map: RasterMap::new(attr, None).ok_or(STATUS_INVALID_PARAMETER)? });
    };
    let bytes = binding.read_attr(handle).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let attrs = syscall::nt_gdi_client::decode_raster(&bytes, handle).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let page = PageAttr::decode(&bytes);
    Ok(RasterDc { rop: page.rop_mode as u16, colors: SharedDcColors { brush: attrs.brush, text: attrs.text.foreground,
        background: attrs.text.background, background_mode: attrs.text.background_mode,
        brush_origin: syscall::nt_gdi_client::brush_origin(&bytes) },
        mode: attrs.stretch_mode, map: RasterMap::new(attr, Some(page)).ok_or(STATUS_INVALID_PARAMETER)? })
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
        |state| state.create_hatch_brush_colorref(style, color),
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
