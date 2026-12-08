//! Process binding for canonical brush work; never performs display I/O under GDI.
use super::*;
use ipc::win32_gdi::{GdiError, GdiManager};
#[path = "brush/shared.rs"]
pub(super) mod shared;
#[path = "brush/publication.rs"]
mod publication;

pub(super) fn with_owner<R>(action: impl FnOnce(&mut GdiManager) -> Result<R, GdiError>) -> Result<R, u64> {
    let cur = sched::live::current().ok_or(STATUS_INVALID_HANDLE)?;
    if !cur.is_nt_personality() { return Err(STATUS_INVALID_HANDLE); }
    let group = Arc::downgrade(&cur.thread_group);
    let mut entries = GDI.lock();
    entries.retain(|entry| entry.group.upgrade().is_some());
    let index = match entries.iter().position(|entry| entry.group.ptr_eq(&group)) {
        Some(index) => index,
        None => { entries.push(new_entry(&cur.thread_group)); entries.len() - 1 }
    };
    action(&mut entries[index].state).map_err(|error| match error {
        GdiError::NoSuchObject => STATUS_INVALID_HANDLE, _ => STATUS_INVALID_PARAMETER,
    })
}

/// COLORREF input becomes XRGB at the ABI boundary. # C: O(processes)
pub(crate) fn create_solid_brush_for_current(color: u32) -> Result<u32, u64> {
    let gate = lifecycle::ClientGate::acquire_current().map_err(|_| STATUS_INVALID_HANDLE)?;
    let cur = sched::live::current().ok_or(STATUS_INVALID_HANDLE)?;
    let group = Arc::downgrade(&cur.thread_group);
    let (handle, binding) = {
        let mut entries = GDI.lock();
        let index = match entries.iter().position(|entry| entry.group.ptr_eq(&group)) {
            Some(index) => index,
            None => { entries.push(new_entry(&cur.thread_group)); entries.len() - 1 }
        };
        let entry = &mut entries[index];
        let handle = entry.state.create_solid_brush_colorref(color).map_err(|_| STATUS_INVALID_PARAMETER)?;
        (handle, entry.client)
    };
    publication::publish_created(handle, |handle| {
        if let Some(binding) = binding {
            let pid = client::current_process_id().map_err(|_| STATUS_INVALID_HANDLE)?;
            binding.publish_handle(&gate, handle, pid).map_err(|_| STATUS_INVALID_PARAMETER)?;
        }
        Ok(())
    }, |handle| {
        with_owner(|state| state.delete_brush(handle))?;
        if let Some(binding) = binding { binding.delete_handle(&gate, handle).map_err(|_| STATUS_INVALID_PARAMETER)?; }
        Ok(())
    })
}

/// Resolve both typed identities against the current process owner. # C: O(processes + DCs + brushes)
pub(crate) fn select_brush_for_current(dc: u64, brush: u64) -> Result<u32, u64> {
    let gate = lifecycle::ClientGate::acquire_current().map_err(|_| STATUS_INVALID_HANDLE)?;
    let (_, binding) = text::snapshot_binding(dc)?;
    let dc = u32::try_from(dc).map_err(|_| STATUS_INVALID_HANDLE)?;
    let brush = u32::try_from(brush).map_err(|_| STATUS_INVALID_HANDLE)?;
    let (previous, live) = with_owner(|state| {
        let previous = state.select_brush(dc, brush)?;
        Ok((previous, state.contains_object(previous)))
    })?;
    publication::finish_selection(previous, live, |handle| {
        if let Some(binding) = binding { binding.delete_handle(&gate, handle).map_err(|_| STATUS_INVALID_PARAMETER)?; }
        Ok(())
    })
}

/// Paint canonical backing; presentation remains the existing EndPaint owner. # C: O(processes + DCs + brushes + pixels)
pub(crate) fn pat_blt_for_current(dc: u64, x: i32, y: i32, width: i32, height: i32, rop: u32) -> Result<(), u64> {
    let _gate = lifecycle::ClientGate::acquire_current().map_err(|_| STATUS_INVALID_HANDLE)?;
    let (_, binding) = text::snapshot_binding(dc)?;
    let dc = u32::try_from(dc).map_err(|_| STATUS_INVALID_HANDLE)?;
    // Usercopy may fault; only copied mapping identity survives the owner lock.
    // A bound record may carry an MM_TEXT window/viewport origin; the fill
    // lands under it as text does.
    let fill = match binding {
        Some(binding) => {
            let bytes = binding.read_text_attr(dc).map_err(|_| STATUS_INVALID_PARAMETER)?;
            Some(shared::fill(&bytes, dc).map_err(|_| STATUS_INVALID_PARAMETER)?)
        }
        None => None,
    };
    with_owner(|state| {
        fill_trace(state, dc, x, y, width, height, rop, fill.map(|(colors, _)| colors.brush));
        match fill {
            Some((colors, origin)) => state.pat_blt_translated(dc, x, y, width, height, rop, colors, origin),
            None => state.pat_blt(dc, x, y, width, height, rop),
        }
    })
}

/// Pattern copies a boot may report. Only a fill that resolves to black or to
/// no solid colour is reported, so ordinary face and window fills stay silent.
#[cfg(feature = "debug-wintrace")]
const FILL_TRACE_BUDGET: u32 = 32;
#[cfg(feature = "debug-wintrace")]
const PATCOPY: u32 = 0x00f0_0021;
/// Reported colour of a selected brush that is not solid, and of one that does not resolve.
#[cfg(feature = "debug-wintrace")]
const NOT_SOLID: u32 = 0xffff_fffe;
#[cfg(feature = "debug-wintrace")]
const UNRESOLVED: u32 = 0xffff_ffff;

/// One line per suspicious brush fill: the DC, the selected brush handle and
/// what it resolves to. A black control background is either a black brush
/// here or a fill that never reached this call. # C: O(DCs + brushes)
#[cfg_attr(not(feature = "debug-wintrace"), allow(unused_variables))]
fn fill_trace(state: &GdiManager, dc: u32, x: i32, y: i32, width: i32, height: i32, rop: u32, dc_brush: Option<u32>) {
    #[cfg(feature = "debug-wintrace")] {
        use core::sync::atomic::{AtomicU32, Ordering};
        use ipc::win32_gdi::BrushStyle;
        static TRACED: AtomicU32 = AtomicU32::new(0);
        if rop != PATCOPY { return; }
        let handle = state.selected_object(dc, ipc::win32_gdi::TYPE_BRUSH).unwrap_or(0);
        let style = state.brush_style(handle, dc_brush.unwrap_or(0));
        let color = match style { Ok(BrushStyle::Solid(color)) => color, Ok(_) => NOT_SOLID, Err(_) => UNRESOLVED };
        if color != 0 && color != NOT_SOLID && color != UNRESOLVED { return; }
        if TRACED.fetch_add(1, Ordering::Relaxed) >= FILL_TRACE_BUDGET { return; }
        klog::write_raw(b"[WINDOWS-PATCOPY] dc="); klog::write_hex_u64(u64::from(dc));
        klog::write_raw(b" brush="); klog::write_hex_u64(u64::from(handle));
        klog::write_raw(b" color="); klog::write_hex_u64(u64::from(color));
        klog::write_raw(b" rect="); klog::write_hex_u64(x as u32 as u64); klog::write_raw(b",");
        klog::write_hex_u64(y as u32 as u64); klog::write_raw(b","); klog::write_hex_u64(width as u32 as u64);
        klog::write_raw(b","); klog::write_hex_u64(height as u32 as u64); klog::write_raw(b"\n");
    }
}

/// Set DC_BRUSH color, returning the previous COLORREF. # C: O(processes + DCs)
pub(crate) fn set_dc_brush_color_for_current(dc: u64, color: u32) -> Result<u32, u64> {
    let _gate = lifecycle::ClientGate::acquire_current().map_err(|_| STATUS_INVALID_HANDLE)?;
    let (_, binding) = text::snapshot_binding(dc)?;
    let dc = u32::try_from(dc).map_err(|_| STATUS_INVALID_HANDLE)?;
    if let Some(binding) = binding {
        // Only BRUSH_COLOR is written, so a translated record is admitted.
        let bytes = binding.read_text_attr(dc).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let (old, encoded) = shared::replacement(&bytes, color).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let address = binding.dc_attr_address(dc).map_err(|_| STATUS_INVALID_PARAMETER)?
            .checked_add(syscall::nt_gdi_client::dc::BRUSH_COLOR as u64).ok_or(STATUS_INVALID_PARAMETER)?;
        uaccess::copy_to_user(address, &encoded).map_err(|_| STATUS_INVALID_PARAMETER)?;
        return Ok(old);
    }
    with_owner(|state| state.set_dc_brush_color(dc, colorref_xrgb(color))).map(colorref_xrgb)
}

fn colorref_xrgb(color: u32) -> u32 { ((color & 0xff) << 16) | (color & 0xff00) | ((color >> 16) & 0xff) }
