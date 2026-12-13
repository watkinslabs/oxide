//! Execution of typed raw win32u GDI operations.
//!
//! The parent raw router owns ABI admission and calls this child after
//! gdi_raw::decode. This module owns no GDI table: object operations use
//! nt_gdi::dispatch, text attributes use the canonical DC wrappers, and
//! glyph rasterization leaves through the registered native callback.

use alloc::vec::Vec;
use super::Operation;
use super::dc_dword::{method as dword_method, Method};
use syscall::{nt::{NtCall, NtService}, nt_native_gdi::{self as text_abi, TextRequest, MeasureRequest}, SyscallArgs};

const STATUS_SUCCESS: u64 = 0;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
// A memory DC initially selects the stock monochrome bitmap.
const DEFAULT_BITMAP_EXTENT: u64 = 1;
const TEB_LAST_ERROR_OFFSET: u64 = 0x68;

/// Execute one admitted raw operation against canonical owners.
/// # C: bounded usercopy plus canonical GDI operation cost
pub(crate) fn dispatch(operation: Operation) -> u64 {
    match operation {
        Operation::CreateCompatibleDc { source } => create_dc(source),
        Operation::DeleteObject { handle } => bool_status(native(NtService::DeleteGdiObject, [handle, 0, 0, 0, 0, 0])),
        Operation::HfontCreate { logfont, size, font_type, flags, data } => create_font(logfont, size, font_type, flags, data),
        Operation::SelectFont { dc, font } => handle_result(native(NtService::SelectGdiFont, [dc, font, 0, 0, 0, 0])),
        Operation::SetDcDword { dc, method, value, previous } => set_dc_dword(dc, method, value, previous),
        Operation::MoveTo { dc, x, y, previous } => move_to(dc, x, y, previous),
        Operation::GetTextMetricsW { dc, metrics, flags } => get_text_metrics(dc, metrics, flags),
        Operation::GetTextExtentExW { dc, text, count, max_extent, nfit, dx, extent, flags } => get_text_extent(dc, text, count, max_extent, nfit, dx, extent, flags),
        Operation::ExtTextOutW { dc, x, y, flags, rect, text, count, dx, code_page } => ext_text_out(dc, x, y, flags, rect, text, count, dx, code_page),
    }
}

fn native(service: NtService, args: [u64; 6]) -> u64 {
    crate::nt_gdi::dispatch(NtCall { service, args: SyscallArgs { a0: args[0], a1: args[1], a2: args[2], a3: args[3], a4: args[4], a5: args[5] } }).unwrap_or(STATUS_INVALID_PARAMETER)
}

fn bool_status(status: u64) -> u64 { (status == STATUS_SUCCESS) as u64 }
fn handle_result(status: u64) -> u64 {
    let value = status as u32;
    if value & 0xc000_0000 == 0xc000_0000 { 0 } else { status }
}

fn create_dc(source: u64) -> u64 {
    if source != 0 {
        let Ok(source) = u32::try_from(source) else { return 0; };
        if crate::nt_gdi::with_gdi(|state| state.dc_attr(source)).is_err() { return 0; }
    }
    handle_result(native(NtService::CreateCompatibleDc, [DEFAULT_BITMAP_EXTENT, DEFAULT_BITMAP_EXTENT, 0, 0, 0, 0]))
}

fn create_font(logfont: u64, size: u32, font_type: u32, flags: u32, data: u64) -> u64 {
    if let Err(error) = super::super::object_raw::validate_hfont_create(logfont, size) {
        if let Some(error) = error.last_error() {
            if let Some(task) = sched::live::current() {
                if task.nt_teb() != 0 {
                    if let Some(address) = task.nt_teb().checked_add(TEB_LAST_ERROR_OFFSET) { let _ = uaccess::put_user_u32(address, error); }
                }
            }
        }
        return 0;
    }
    let mut bytes = [0u8; ipc::win32_gdi::LOGFONTW_BYTES];
    if uaccess::copy_from_user(&mut bytes, logfont).is_err() { return 0; }
    let _ = (font_type, flags, data);
    crate::nt_gdi::create_font_record_for_current(bytes).map(|handle| handle as u64).unwrap_or(0)
}

fn set_dc_dword(dc: u64, method: u32, value: u32, previous: u64) -> u64 {
    use crate::nt_gdi_text_policy::set_dword_result;
    let store = |pointer, old| uaccess::put_user_u32(pointer, old).is_ok();
    let Some(method) = dword_method(method) else { return 0; };
    let attribute = match method {
        Method::DcBrushColor => return set_dword_result(previous, crate::nt_gdi::set_dc_brush_color_for_current(dc, value), store),
        Method::DcPenColor => return set_dword_result(previous, crate::nt_gdi::set_dc_pen_color_for_current(dc, value), store),
        Method::MapMode => {
            let device = crate::nt_gdi::dc_state::device_geometry();
            return set_dword_result(previous, page_field(dc, |state, dc| state.set_map_mode(dc, value, device).map_err(|_| ())), store);
        }
        Method::GraphicsMode => return set_dword_result(previous, page_field(dc, |state, dc| state.set_graphics_mode(dc, value).map_err(|_| ())), store),
        Method::Rop2 => return set_dword_result(previous, page_field(dc, |state, dc| state.set_rop2(dc, value).map_err(|_| ())), store),
        Method::BkColor => ipc::win32_gdi::TextAttribute::Background,
        Method::BkMode => ipc::win32_gdi::TextAttribute::BackgroundMode,
        Method::TextColor => ipc::win32_gdi::TextAttribute::Foreground,
        Method::TextAlign => ipc::win32_gdi::TextAttribute::Alignment,
    };
    set_dword_result(previous, crate::nt_gdi::set_text_attribute_for_current(dc, attribute, value), store)
}

/// Set one client-visible DC field through its record owner, answering the
/// value it replaced. # C: canonical owner operation plus two record copies
fn page_field(dc: u64, set: impl FnOnce(&mut ipc::win32_gdi::GdiManager, u32) -> Result<u32, ()>) -> Result<u32, u64> {
    let dc = u32::try_from(dc).map_err(|_| STATUS_INVALID_PARAMETER)?;
    match crate::nt_gdi::dc_state::with_dc_page(dc, |state| Ok(set(state, dc))) { Ok(Ok(old)) => Ok(old), _ => Err(STATUS_INVALID_PARAMETER) }
}

fn move_to(dc: u64, x: i32, y: i32, previous: u64) -> u64 {
    crate::nt_gdi_text_policy::move_to_result(previous,
        crate::nt_gdi::text_snapshot_for_current(dc).map(|state| state.attributes.current_position),
        |pointer, bytes| uaccess::copy_to_user(pointer, bytes).is_ok(),
        || crate::nt_gdi::set_text_position_for_current(dc, (x, y)).is_ok())
}

fn get_text_metrics(dc: u64, pointer: u64, flags: u32) -> u64 {
    let Some(mut request) = measure_request(dc, text_abi::MEASURE_METRICS) else { return 0; };
    request.metrics = pointer;
    request.flags = flags;
    crate::nt_native_gdi::begin_measure(request)
}

/// `GetTextExtentExW` through the selected face's backend measurement.
/// # C: O(count) plus the backend
pub(crate) fn get_text_extent(dc: u64, text: u64, count: i32, max_extent: i32, nfit: u64, dx: u64, extent: u64, flags: u32) -> u64 {
    if count < 0 { crate::nt_native_gdi::measure_refused(dc, text_abi::MEASURE_EXTENT, b"count"); return 0; }
    let Some(mut request) = measure_request(dc, text_abi::MEASURE_EXTENT) else { return 0; };
    request.text = text;
    request.count = count as u32;
    request.max_extent = max_extent;
    request.fit = nfit;
    request.cumulative = dx;
    request.extent = extent;
    request.flags = flags;
    crate::nt_native_gdi::begin_measure(request)
}

fn measure_request(dc: u64, kind: u32) -> Option<MeasureRequest> {
    let Ok(state) = crate::nt_gdi::text_snapshot_for_current(dc) else { crate::nt_native_gdi::measure_refused(dc, kind, b"snapshot"); return None; };
    let font = state.font;
    let (height, width, weight, italic) = (font.height, font.width, font.weight, font.italic as u32);
    Some(MeasureRequest { version: text_abi::VERSION, size: core::mem::size_of::<MeasureRequest>() as u32,
        dc, kind, count: 0, height, width, weight, italic, max_extent: 0, flags: 0,
        text: 0, metrics: 0, extent: 0, fit: 0, cumulative: 0,
        break_extra: state.break_extra, break_rem: state.break_rem, face: font.face })
}

pub(crate) fn ext_text_out(dc: u64, x: i32, y: i32, flags: u32, rect: u64, text: u64, count: u32, dx: u64, code_page: u32) -> u64 {
    use super::text_trace;
    let Ok((state, attr)) = crate::nt_gdi::mapped_text_snapshot(dc) else { text_trace::refused(dc, b"snapshot"); return 0; };
    let Ok(input) = super::text_output::validate(flags, rect, text, count, dx, code_page) else { text_trace::refused(dc, b"admit"); return 0; };
    // An enhanced-metafile DC records the EMR in the client driver; it has no
    // raster surface for the native glyph backend to enter. Success still
    // admits the record, just as line and shape operations bypass raster.
    if ipc::win32_gdi::DcKind::of_handle(dc as u32) == Some(ipc::win32_gdi::DcKind::EnhMetafile) { return 1; }
    if record_outline_text(dc, x, y, &input, &state) { return 1; }
    let font = state.font;
    let (height, width, weight, italic) = (font.height, font.width, font.weight, font.italic as u32);
    // A current-position run is placed at the DC's current position, not at
    // the point the call named.
    let alignment = state.attributes.alignment;
    let (x, y) = if alignment & syscall::nt_native_gdi::TA_UPDATECP != 0 { state.attributes.current_position } else { (x, y) };
    let has_rect = input.rect.is_some();
    // The record's COLORREFs resolve against the context as the run is drawn.
    let Ok((foreground, background, indexed)) = crate::nt_gdi::with_gdi(|gdi| {
        let dc = dc as u32;
        Ok((gdi.dc_rgb(dc, state.attributes.foreground), gdi.dc_rgb(dc, state.attributes.background),
            gdi.memory_dc_surface_bpp(dc)?.is_some_and(|depth| depth <= 8)))
    }) else { text_trace::refused(dc, b"colors"); return 0; };
    // Resolve quality for this draw only. Indexed targets need binary outlines
    // before overlapping glyphs are combined into a single mask.
    let mut face = font.face;
    if indexed { face.quality = text_abi::NONANTIALIASED_QUALITY; }
    let mut raw_rect = [0u8; 16];
    if let Some(rect) = input.rect { if uaccess::copy_from_user(&mut raw_rect, rect).is_err() { text_trace::refused(dc, b"rect"); return 0; } }
    let mut request_rect = [0i32; 4];
    for (index, slot) in request_rect.iter_mut().enumerate() { *slot = i32::from_le_bytes(raw_rect[index * 4..index * 4 + 4].try_into().unwrap()); }
    let request = TextRequest { version: syscall::nt_native_gdi::VERSION, size: core::mem::size_of::<TextRequest>() as u32,
        dc, x, y, flags: input.flags, count: input.count, text: input.text, advances: input.advances.unwrap_or(0), rect: request_rect, height,
        width, weight, italic, foreground, background, has_rect: has_rect as u32, reserved: 0,
        background_mode: state.attributes.background_mode, alignment: state.attributes.alignment,
        current_x: state.attributes.current_position.0, current_y: state.attributes.current_position.1,
        break_extra: state.break_extra, break_rem: state.break_rem, face };
    let Some((request, space)) = attr.map_text_run(request) else { text_trace::refused(dc, b"coordinates"); return 0; };
    let answer = crate::nt_native_gdi::begin(request, &attr);
    let drawn = syscall::nt_native_gdi::answer_drawn(answer);
    text_trace::admitted(dc, input.flags, input.count, x, y, request.advances, drawn as u64);
    if !drawn { return 0; }
    let width = space.width_to_logical(syscall::nt_native_gdi::answer_width(answer));
    if let Some(position) = syscall::nt_native_gdi::updated_position(alignment, input.count, (x, y), width) {
        let _ = crate::nt_gdi::set_text_position_for_current(dc, position);
    }
    1
}

fn record_outline_text(dc: u64, x: i32, y: i32, input: &super::text_output::Request,
    state: &ipc::win32_gdi::TextState) -> bool {
    const GGO_BEZIER: u32 = 3;
    const GGO_GLYPH_INDEX: u32 = 0x80;
    const IDENTITY: [u16; syscall::nt_native_gdi::MAT2_WORDS as usize] = [0, 1, 0, 0, 0, 0, 0, 1];
    let Ok(true) = crate::nt_gdi::with_gdi(|gdi| gdi.path_recording(dc as u32)) else { return false; };
    // The stock System face is bitmap-backed in the runtime. Other selected
    // faces are eligible for the scalable outline callback.
    if state.font.face.face_name() == [b'S' as u16, b'y' as u16, b's' as u16, b't' as u16,
        b'e' as u16, b'm' as u16] { return false; }
    let mut units: Vec<u16> = Vec::new();
    if units.try_reserve_exact(input.count as usize).is_err() { return false; }
    units.resize(input.count as usize, 0);
    if input.count != 0 {
        let bytes = unsafe { core::slice::from_raw_parts_mut(units.as_mut_ptr().cast::<u8>(), units.len() * 2) };
        if uaccess::copy_from_user(bytes, input.text).is_err() { return false; }
    }
    let flags = GGO_BEZIER | u32::from(input.flags & syscall::nt_native_gdi::GLYPH_INDEX != 0) * GGO_GLYPH_INDEX;
    let mut cursor = x;
    let mut recorded = false;
    for unit in units {
        let request = syscall::nt_native_gdi::QueryRequest {
            version: syscall::nt_native_gdi::VERSION,
            size: core::mem::size_of::<syscall::nt_native_gdi::QueryRequest>() as u32,
            dc, kind: syscall::nt_native_gdi::QUERY_GLYPH_OUTLINE, flags,
            height: state.font.height, width: state.font.width, weight: state.font.weight,
            italic: u32::from(state.font.italic), first: u32::from(unit),
            count: syscall::nt_native_gdi::MAT2_WORDS, input: 0, output: 0, table: 0, offset: 0,
            capacity: 0, reserved: 0, aux: 0, value: 0,
            aux_bytes: syscall::nt_native_gdi::GLYPH_METRICS_BYTES, reserved2: 0, face: state.font.face,
        };
        let Some((outline, metrics)) = crate::nt_native_gdi::glyph_outline(request, IDENTITY, 64 * 1024) else { return false; };
        let advance = i16::from_le_bytes([metrics[16], metrics[17]]) as i32;
        if !outline.is_empty() {
            let Ok(true) = crate::nt_gdi::with_gdi(|gdi| gdi.path_glyph_outline(dc as u32,
                ipc::win32_gdi::region::scan::Point { x: cursor, y }, &outline)) else { return false; };
            recorded = true;
        }
        cursor = cursor.saturating_add(advance);
    }
    recorded
}
