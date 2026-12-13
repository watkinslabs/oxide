//! Kernel binding: the canonical owner answers, then results reach user memory.
use super::{Call, MAX_ARGUMENTS, argument_count, failure};
use crate::nt_gdi::dc_state::with_dc_page;
use crate::nt_gdi::{create_object_for_current, delete_with_for_current, LifecycleError};
use ipc::win32_gdi::{Rect, GDI_ERROR};

/// Four little-endian LONG fields.
const RECT_BYTES: usize = 16;
/// One little-endian single-precision float.
const FLOAT_BYTES: usize = 4;

/// # C: canonical owner operation plus bounded usercopy
pub(crate) fn route(ordinal: u64, args: &[u64]) -> Option<u64> {
    let count = argument_count(ordinal)?;
    let Some(full) = crate::nt_wine_window::raw_gather::gather(args, count) else { return Some(failure(ordinal)); };
    super::route(ordinal, &full[..count.min(MAX_ARGUMENTS)], execute)
}

fn execute(call: Call) -> u64 {
    match call {
        Call::Constant(value) => value,
        Call::Gamma { dc, address, write } => {
            use ipc::win32_gdi::{GammaRamp, GAMMA_BYTES};
            let mut buffer = alloc::vec::Vec::new();
            if address == 0 || buffer.try_reserve_exact(GAMMA_BYTES).is_err() { return 0; }
            buffer.resize(GAMMA_BYTES,0);
            if write {
                if uaccess::copy_from_user(&mut buffer,address).is_err() { return 0; }
                let Ok(ramp) = GammaRamp::decode(buffer) else { return 0; };
                u64::from(with_dc_page(dc, |state| state.set_gamma(dc,ramp)).is_ok())
            } else {
                u64::from(with_dc_page(dc, |state| state.read_gamma(dc,&mut buffer)).is_ok()
                    && uaccess::copy_to_user(address,&buffer).is_ok())
            }
        }
        Call::SaveDc { dc } => u64::from(with_dc_page(dc, |state| state.save_dc(dc)).unwrap_or(0)),
        Call::RestoreDc { dc, level } => u64::from(with_dc_page(dc, |state| state.restore_dc(dc, level)).is_ok()),
        Call::ResetDc { dc } => u64::from(with_dc_page(dc, |state| state.reset_device_mode(dc)).unwrap_or(false)),
        Call::SetLayout { dc, layout } => match with_dc_page(dc, |state| state.set_layout(dc, layout)) {
            Ok(previous) => u64::from(previous), Err(_) => u64::from(GDI_ERROR) },
        Call::GetBoundsRect { dc, rect, flags } => {
            match with_dc_page(dc, |state| state.get_bounds_rect(dc, rect != 0, flags)) {
                Err(_) => 0,
                Ok((result, value)) => match value {
                    Some(value) if !write_rect(rect, value) => 0,
                    _ => u64::from(result),
                },
            }
        }
        Call::SetBoundsRect { dc, rect, flags } => {
            let supplied = if rect == 0 { None } else { match read_rect(rect) { Some(value) => Some(value), None => return 0 } };
            with_dc_page(dc, |state| state.set_bounds_rect(dc, supplied, flags)).map(u64::from).unwrap_or(0)
        }
        Call::GetMiterLimit { dc, limit } => match with_dc_page(dc, |state| state.miter_limit(dc)) {
            Err(_) => 0,
            Ok(value) => u64::from(limit == 0 || write_float(limit, value)),
        },
        Call::SetMiterLimit { dc, limit_bits, previous } => {
            match with_dc_page(dc, |state| state.set_miter_limit(dc, limit_bits)) {
                Err(_) => 0,
                Ok(value) => u64::from(previous == 0 || write_float(previous, value)),
            }
        }
        Call::SetPixelFormat { dc, format } => u64::from(with_dc_page(dc, |state| state.set_pixel_format(dc, format)).unwrap_or(false)),
        // Creation and its client-table entry are one step under the process
        // gate, as is deletion and the entry's clear.
        Call::CreateClientObj { kind } => create_object_for_current(|state| state.create_client_obj(kind),
            |state, handle| state.delete_client_obj(handle)).map(u64::from).unwrap_or(0),
        Call::DeleteClientObj { handle } => u64::from(delete_with_for_current(|state| state.delete_client_obj(handle)).is_ok()),
        // Published as a DC, attribute block included: the client finds its
        // recording state through that block, so a bare handle entry would
        // make every metafile DC unusable.
        Call::CreateMetafileDc => {
            let Some((width,height)) = crate::nt_wine_window::metrics::virtual_screen_size(crate::nt_compositor::monitors_current) else { return 0; };
            crate::nt_gdi::create_display_dc_for_current(width, height, super::OPEN_METAFILE_DC).map(u64::from).unwrap_or(0)
        }
        Call::ExtCreatePen { style, width, brush_style, color: colorref, client_hatch, hatch, style_count, style_bits } => {
            use ipc::win32_gdi::{PS_STYLE_MASK, PS_USERSTYLE, MAX_STYLE_ENTRIES};
            if style & PS_STYLE_MASK == PS_USERSTYLE {
                // A nonpositive signed count preserves the caller's last error.
                if (style_count as i32) <= 0 { return 0; }
                if style_count as usize > MAX_STYLE_ENTRIES || style_bits == 0 { return invalid_pen(); }
            } else if style_count != 0 || style_bits != 0 {
                return invalid_pen();
            }
            let Some(entries) = read_style_entries(style_bits, style_count) else { return 0; };
            let color = ipc::win32_gdi::colorref_xrgb(colorref);
            // Packed DIBs may point to temporarily locked caller memory. Snapshot
            // them before acquiring the object owner or returning to user mode.
            let dib = if brush_style == ipc::win32_gdi::BS_DIBPATTERNPT {
                let Some(pattern) = crate::nt_wine_window::read_dib_pattern(hatch, colorref) else { return invalid_pen(); };
                Some(pattern)
            } else { None };
            match create_object_for_current(|state| state.create_ext_pen_with_brush(style, width, brush_style, color,
                &entries, colorref, client_hatch, hatch, dib),
                |state, handle| state.delete_pen(handle)) {
                Ok(handle) => u64::from(handle),
                Err(LifecycleError::Canonical(ipc::win32_gdi::GdiError::InvalidDimensions)) => invalid_pen(),
                Err(_) => 0,
            }
        }
    }
}

fn invalid_pen() -> u64 {
    const ERROR_INVALID_PARAMETER: u32 = 87;
    crate::nt_window::report_last_error(ERROR_INVALID_PARAMETER);
    0
}

/// A style array is bounded by the pen owner's own limit, so a hostile count
/// can never drive an unbounded copy. # C: O(N_entries)
fn read_style_entries(address: u64, count: u32) -> Option<alloc::vec::Vec<u32>> {
    let mut entries = alloc::vec::Vec::new();
    if count == 0 { return Some(entries); }
    if address == 0 || count as usize > ipc::win32_gdi::MAX_STYLE_ENTRIES { return None; }
    entries.try_reserve_exact(count as usize).ok()?;
    for index in 0..count as u64 {
        entries.push(uaccess::get_user_u32(address.checked_add(index * 4)?).ok()?);
    }
    Some(entries)
}

fn write_rect(address: u64, rect: Rect) -> bool {
    if address == 0 { return true; }
    let mut bytes = [0u8; RECT_BYTES];
    for (index, field) in [rect.left, rect.top, rect.right, rect.bottom].iter().enumerate() {
        bytes[index * 4..index * 4 + 4].copy_from_slice(&field.to_le_bytes());
    }
    uaccess::copy_to_user(address, &bytes).is_ok()
}

fn read_rect(address: u64) -> Option<Rect> {
    let field = |offset: u64| uaccess::get_user_u32(address.checked_add(offset)?).ok().map(|value| value as i32);
    Some(Rect { left: field(0)?, top: field(4)?, right: field(8)?, bottom: field(12)? })
}

fn write_float(address: u64, value: f32) -> bool {
    let bytes: [u8; FLOAT_BYTES] = value.to_le_bytes();
    uaccess::copy_to_user(address, &bytes).is_ok()
}
