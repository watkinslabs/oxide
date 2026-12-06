//! One window's own nonclient frame: the band it reserves at a size
//! calculation and the pixels it draws there at a nonclient paint.
//!
//! Both come from the one owner of what a frame is, so a control whose sunken
//! edge is drawn and a client area that was never inset for it cannot happen:
//! the edge would be drawn under the control's own content and read as no
//! edge at all.
use alloc::vec::Vec;
use ipc::win32_menu::MenuRect;
use ipc::win32_window::nonclient_frame::{client_edge_ops, default_client_rect, frame_ops, left_scrollbar, own_styles, size_box, FrameMetrics, ScrollBand};
use ipc::win32_window::WindowId;
use super::owner::with_entry;

/// `SM_CXFRAME`, `SM_CXDLGFRAME`, `SM_CXEDGE`, `SM_CXPADDEDBORDER`: the frame
/// dimensions in the metric owner's own units.
const SM_CXDLGFRAME: i32 = 7;
const SM_CXFRAME: i32 = 32;
const SM_CXEDGE: i32 = 45;
const SM_CXPADDEDBORDER: i32 = 92;
const SM_CXVSCROLL: i32 = 2;
const SM_CYHSCROLL: i32 = 3;
/// Bytes of the `RECT` a nonclient size calculation is handed.
const NCCALCSIZE_CLIENT_RECT: usize = 16;

/// # C: O(1)
fn metrics() -> FrameMetrics {
    let metric = |index| ipc::win32_gdi::system_metric_default(index).unwrap_or(0);
    FrameMetrics { frame: metric(SM_CXFRAME), dlg_frame: metric(SM_CXDLGFRAME), edge: metric(SM_CXEDGE), padded_border: metric(SM_CXPADDEDBORDER) }
}

/// # C: O(1)
fn bars() -> ScrollBand {
    let metric = |index| ipc::win32_gdi::system_metric_default(index).unwrap_or(0);
    ScrollBand { cx: metric(SM_CXVSCROLL), cy: metric(SM_CYHSCROLL) }
}

/// Default `WM_NCPAINT`, in the reference order: the frame, the client edge
/// and the size box; the menu bar; then each standard scroll bar, which the
/// bar raster records as painted. # C: O(N_windows + N_items + frame pixels); # Sleeps: yes
pub(crate) fn default_nc_paint(hwnd: u64) {
    let _ = nc_paint_for_current(hwnd);
    let _ = super::menu_raw::bar::nc_paint_for_current(hwnd);
    super::scroll::track_live::nc_paint(hwnd);
}

/// The frame one window draws for itself: the styles left after the window
/// manager's own decoration, the window's rectangle in its own coordinates,
/// and whether it holds activation. Absent when the window is gone.
/// # C: O(N_windows)
fn frame_of(hwnd: u64) -> Option<(u32, u32, MenuRect, bool)> {
    let window = WindowId::from_raw(u32::try_from(hwnd).ok()?)?;
    with_entry(|entry| {
        let record = entry.windows.lock().get(window)?;
        let (style, ex_style) = (record.style, record.ex_style);
        let rect = entry.windows.lock().rect(window)?;
        let decorated = syscall::nt_compositor::managed::at_creation(style, ex_style);
        let (style, ex_style) = own_styles(style, ex_style, decorated);
        let active = entry.windows.lock().active_window() == Some(window);
        Some((style, ex_style, MenuRect { left: 0, top: 0, right: rect.right - rect.left, bottom: rect.bottom - rect.top }, active))
    }).flatten()
}

/// Draw one window's own frame into its window-wide device context, before
/// the menu bar takes its band and the client edge is drawn inside what is
/// left. A window whose frame is entirely the window manager's draws nothing
/// and says so, leaving the nonclient message to whatever draws next.
/// # C: O(N_windows + frame pixels)
#[inline(never)]
pub(crate) fn nc_paint_for_current(hwnd: u64) -> Option<()> {
    let (style, ex_style, rect, active) = frame_of(hwnd)?;
    let (width, height) = (rect.right, rect.bottom);
    if width <= 0 || height <= 0 { return None; }
    let mut ops = Vec::new();
    let inside = frame_ops(rect, style, ex_style, active, metrics(), &mut ops);
    // The menu bar owns the band under the frame; the client edge is drawn
    // around what is left after it, which is where the client area starts.
    let bar = super::menu_raw::bar::height_for_current(hwnd, inside.right - inside.left).max(0);
    let inside = MenuRect { top: inside.top.saturating_add(bar), ..inside };
    let inside = client_edge_ops(inside, ex_style, &mut ops);
    if let Some(rect) = size_box(inside, style, ex_style, bars()) {
        ops.push(ipc::win32_menu::draw::MenuDrawOp::Fill { rect, color: ipc::win32_gdi::SystemColor::Face });
    }
    if ops.is_empty() { return None; }
    let window = u32::try_from(hwnd).ok()?;
    let dc = crate::nt_gdi::get_dc_ex_for_current(window,0,ipc::win32_gdi::DCX_WINDOW|ipc::win32_gdi::DCX_USESTYLE);
    let handle = u32::try_from(dc).ok().filter(|handle| *handle != 0)?;
    for op in &ops {
        if let ipc::win32_menu::draw::MenuDrawOp::Fill { rect, color } = op { super::menu_draw::fill(dc, *rect, *color); }
    }
    let _ = crate::nt_gdi::release_dc_lease_for_current(handle);
    Some(())
}

/// Default `WM_NCCALCSIZE`: replace the first rectangle the message carries
/// with the client rectangle the frame, the menu bar, the client edge and the
/// standard scroll bars leave of it. A FALSE wParam carries a screen
/// rectangle, where a right-to-left layout swaps the scroll-bar side.
/// # C: O(N_windows + N_items + usercopy)
#[inline(never)]
pub(crate) fn nc_calc_size_for_current(hwnd: u64, wparam: u64, lparam: u64) -> Option<()> {
    if lparam == 0 { return None; }
    let (style, ex_style, _, _) = frame_of(hwnd)?;
    let mut bytes = [0u8; NCCALCSIZE_CLIENT_RECT];
    if uaccess::copy_from_user(&mut bytes, lparam).is_err() { return None; }
    let value = |index: usize| i32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap());
    let rect = MenuRect { left: value(0), top: value(1), right: value(2), bottom: value(3) };
    let left_bar = left_scrollbar(ex_style, wparam == 0);
    let client = default_client_rect(rect, style, ex_style, metrics(), bars(), left_bar,
        |width| super::menu_raw::bar::height_for_current(hwnd, width));
    for (index, value) in [client.left, client.top, client.right, client.bottom].into_iter().enumerate() {
        if uaccess::copy_to_user(lparam + index as u64 * 4, &value.to_le_bytes()).is_err() { return None; }
    }
    Some(())
}
