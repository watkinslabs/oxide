//! The frame a window draws for itself: what it takes off its own window
//! rectangle before the client area starts, and the fills that put it on the
//! surface. Both answers come from one place, so a frame that is drawn and a
//! band that is reserved for it cannot disagree.
//!
//! A window server that decorates a window it manages draws part of that frame
//! itself - a title bar, a resize border - outside anything the application
//! owns. Those parts are named here and taken out of the styles the window
//! draws for itself, exactly as the styles a decorating server draws are taken
//! out of the rectangle a client surface is given.

use alloc::vec::Vec;
use crate::win32_gdi::SystemColor;
use crate::win32_menu::draw::{edge_extent, rect_edge, MenuDrawOp, BDR_SUNKENOUTER, BF_RECT, EDGE_RAISED, EDGE_SUNKEN};
use crate::win32_menu::MenuRect;
use super::styles::{WS_BORDER, WS_CAPTION, WS_CHILD, WS_DLGFRAME, WS_EX_CLIENTEDGE, WS_EX_DLGMODALFRAME, WS_EX_LAYOUTRTL, WS_EX_STATICEDGE,
    WS_HSCROLL, WS_MINIMIZE, WS_POPUP, WS_THICKFRAME, WS_VSCROLL};
use super::set_cursor::{HTBOTTOM, HTBOTTOMLEFT, HTBOTTOMRIGHT, HTLEFT, HTRIGHT, HTTOP, HTTOPLEFT, HTTOPRIGHT};
use super::nonclient_menu::{menu_bar_hit_test, scroll_bar_hit_test, HTBORDER, HTCLIENT, HTNOWHERE};
use super::WindowRect;

/// Places the vertical bar on the left edge.
pub const WS_EX_LEFTSCROLLBAR: u32 = 0x0000_4000;

/// Frame dimensions, in pixels, from the metric owner: the resize border, the
/// dialog frame inside it, one edge of a raised or sunken border, and the
/// padding a resize border carries beyond the dialog frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameMetrics { pub frame: i32, pub dlg_frame: i32, pub edge: i32, pub padded_border: i32 }

/// Styles whose frame a decorating window server draws for a window it
/// manages: the title bar and the resize border around it.
pub const SERVER_STYLES: u32 = WS_CAPTION | WS_THICKFRAME;
/// Extended styles of that same server-drawn border.
pub const SERVER_EX_STYLES: u32 = WS_EX_DLGMODALFRAME;

/// The styles whose frame the window draws for itself. A window the server
/// decorates keeps only the parts the server does not draw; every other
/// window draws its whole frame. # C: O(1)
pub const fn own_styles(style: u32, ex_style: u32, decorated: bool) -> (u32, u32) {
    if decorated { (style & !SERVER_STYLES, ex_style & !SERVER_EX_STYLES) } else { (style, ex_style) }
}

/// A static outer frame is the one border drawn before any other, and only
/// when no modal frame replaces it. # C: O(1)
pub const fn static_outer_frame(ex_style: u32) -> bool {
    ex_style & (WS_EX_DLGMODALFRAME | WS_EX_STATICEDGE) == WS_EX_STATICEDGE
}

/// Whether the window carries the raised outer edge a sizing or dialog frame
/// is drawn inside. # C: O(1)
pub const fn big_frame(style: u32, ex_style: u32) -> bool {
    style & (WS_THICKFRAME | WS_DLGFRAME) != 0 || ex_style & WS_EX_DLGMODALFRAME != 0
}

/// How far the client area sits inside the window rectangle for the frame the
/// window draws itself, before any menu bar. Minimised windows have no client
/// area to inset. # C: O(1)
pub const fn client_inset(style: u32, ex_style: u32, m: FrameMetrics) -> i32 {
    if style & WS_MINIMIZE != 0 { return 0; }
    let mut inset = if ex_style & (WS_EX_STATICEDGE | WS_EX_DLGMODALFRAME) == WS_EX_STATICEDGE { 1 }
        else if ex_style & WS_EX_DLGMODALFRAME != 0 || style & (WS_THICKFRAME | WS_DLGFRAME) != 0 { 2 } else { 0 };
    if style & WS_THICKFRAME != 0 { inset += m.frame - m.dlg_frame + m.padded_border; }
    if style & (WS_BORDER | WS_DLGFRAME) != 0 || ex_style & WS_EX_DLGMODALFRAME != 0 { inset += 1; }
    if ex_style & WS_EX_CLIENTEDGE != 0 { inset += m.edge; }
    inset
}

/// The colour the border inside the outer edge is drawn in. # C: O(1)
const fn border_color(style: u32, ex_style: u32) -> SystemColor {
    if ex_style & (WS_EX_DLGMODALFRAME | WS_EX_CLIENTEDGE) != 0 { SystemColor::Face }
    else if ex_style & WS_EX_STATICEDGE != 0 { SystemColor::WindowFrame }
    else if style & (WS_DLGFRAME | WS_THICKFRAME) != 0 { SystemColor::Face }
    else { SystemColor::WindowFrame }
}

/// One band of `width` around the inside of `rect`, in `color`. # C: O(1)
fn band(rect: MenuRect, width: i32, height: i32, color: SystemColor, into: &mut Vec<MenuDrawOp>) {
    if width <= 0 || height <= 0 { return; }
    let mut push = |rect: MenuRect| into.push(MenuDrawOp::Fill { rect, color });
    push(MenuRect { bottom: rect.top.saturating_add(height), ..rect });
    push(MenuRect { right: rect.left.saturating_add(width), ..rect });
    push(MenuRect { top: rect.bottom.saturating_sub(height), ..rect });
    push(MenuRect { left: rect.right.saturating_sub(width), ..rect });
}

/// Shrink a rectangle by one drawn border on every side. # C: O(1)
const fn deflate(rect: MenuRect, width: i32, height: i32) -> MenuRect {
    MenuRect { left: rect.left + width, top: rect.top + height, right: rect.right - width, bottom: rect.bottom - height }
}

/// The frame's fills, in the order they are drawn, and the rectangle left
/// inside them: the outer edge first, then the resize border, then the border
/// or dialog frame inside it. The caller draws its caption and menu bar in
/// what is left before calling `client_edge` for the rest.
/// # C: O(1)
pub fn frame_ops(rect: MenuRect, style: u32, ex_style: u32, active: bool, m: FrameMetrics, into: &mut Vec<MenuDrawOp>) -> MenuRect {
    let mut rect = rect;
    if static_outer_frame(ex_style) {
        rect_edge(rect, BDR_SUNKENOUTER, BF_RECT, 1, into);
        rect = deflate(rect, edge_extent(BDR_SUNKENOUTER, 1), edge_extent(BDR_SUNKENOUTER, 1));
    } else if big_frame(style, ex_style) {
        rect_edge(rect, EDGE_RAISED, BF_RECT, 1, into);
        rect = deflate(rect, edge_extent(EDGE_RAISED, 1), edge_extent(EDGE_RAISED, 1));
    }
    if style & WS_THICKFRAME != 0 {
        let (width, height) = (m.frame - m.dlg_frame, m.frame - m.dlg_frame);
        band(rect, width, height, if active { SystemColor::ActiveBorder } else { SystemColor::InactiveBorder }, into);
        rect = deflate(rect, width, height);
    }
    if style & (WS_BORDER | WS_DLGFRAME) != 0 || ex_style & WS_EX_DLGMODALFRAME != 0 {
        let (width, height) = (m.dlg_frame - m.edge, m.dlg_frame - m.edge);
        band(rect, width, height, border_color(style, ex_style), into);
        rect = deflate(rect, width, height);
    }
    rect
}

/// The sunken edge a client edge draws around what is left of the frame,
/// after the caption and the menu bar have taken their bands. # C: O(1)
pub fn client_edge_ops(rect: MenuRect, ex_style: u32, into: &mut Vec<MenuDrawOp>) -> MenuRect {
    if ex_style & WS_EX_CLIENTEDGE == 0 { return rect; }
    rect_edge(rect, EDGE_SUNKEN, BF_RECT, 1, into);
    deflate(rect, edge_extent(EDGE_SUNKEN, 1), edge_extent(EDGE_SUNKEN, 1))
}

/// The standard scroll-bar bands: `SM_CXVSCROLL` wide, `SM_CYHSCROLL` tall.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScrollBand { pub cx: i32, pub cy: i32 }

/// Whether the vertical bar sits on the left. A right-to-left layout swaps the
/// side only for a rectangle in screen coordinates. # C: O(1)
pub const fn left_scrollbar(ex_style: u32, screen: bool) -> bool {
    let flip = if screen && ex_style & WS_EX_LAYOUTRTL != 0 { WS_EX_LEFTSCROLLBAR } else { 0 };
    (ex_style ^ flip) & WS_EX_LEFTSCROLLBAR != 0
}

/// Default `WM_NCCALCSIZE` of one window rectangle, in its order: the frame,
/// the menu bar (`menu` answers its height for the width left inside the
/// frame), the client edge when room for two edges is left, then each styled
/// scroll bar when room for it is left. A minimised window has no client area.
/// # C: O(1) plus `menu`
pub fn default_client_rect(rect: MenuRect, style: u32, ex_style: u32, m: FrameMetrics, bars: ScrollBand, left_bar: bool,
    menu: impl FnOnce(i32) -> i32) -> MenuRect {
    if style & WS_MINIMIZE != 0 { return MenuRect { right: rect.left, bottom: rect.top, ..rect }; }
    let inset = client_inset(style, ex_style & !WS_EX_CLIENTEDGE, m);
    let mut r = MenuRect { left: rect.left.saturating_add(inset), top: rect.top.saturating_add(inset),
        right: rect.right.saturating_sub(inset), bottom: rect.bottom.saturating_sub(inset) };
    r.top = r.top.saturating_add(menu(r.right.saturating_sub(r.left)).max(0));
    let extent = |r: &MenuRect| (r.right.saturating_sub(r.left), r.bottom.saturating_sub(r.top));
    if ex_style & WS_EX_CLIENTEDGE != 0 && extent(&r).0 > 2 * m.edge && extent(&r).1 > 2 * m.edge {
        r = MenuRect { left: r.left + m.edge, top: r.top + m.edge, right: r.right - m.edge, bottom: r.bottom - m.edge };
    }
    if style & WS_VSCROLL != 0 && extent(&r).0 >= bars.cx {
        if left_bar { r.left = r.left.saturating_add(bars.cx); } else { r.right = r.right.saturating_sub(bars.cx); }
    }
    if style & WS_HSCROLL != 0 && extent(&r).1 > bars.cy { r.bottom = r.bottom.saturating_sub(bars.cy); }
    if r.top > r.bottom { r.bottom = r.top; }
    if r.left > r.right { r.right = r.left; }
    r
}

/// The size box a window with both standard bars fills in the corner they
/// leave, inside what the client edge left of the frame. # C: O(1)
pub fn size_box(inside: MenuRect, style: u32, ex_style: u32, bars: ScrollBand) -> Option<MenuRect> {
    if style & (WS_HSCROLL | WS_VSCROLL) != WS_HSCROLL | WS_VSCROLL { return None; }
    let mut r = inside;
    if ex_style & WS_EX_LEFTSCROLLBAR != 0 { r.right = r.left.saturating_add(bars.cx).saturating_add(1); }
    else { r.left = r.right.saturating_sub(bars.cx).saturating_add(1); }
    r.top = r.bottom.saturating_sub(bars.cy).saturating_add(1);
    Some(r)
}

/// Pixel sizes the hit test reads: `SM_C[XY]FRAME`, `SM_C[XY]DLGFRAME`,
/// `SM_C[XY]BORDER` and the `SM_C[XY]SIZE` corner reach of a sizing border.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HitMetrics { pub frame: (i32, i32), pub dlg_frame: (i32, i32), pub border: (i32, i32), pub size: (i32, i32) }

const fn has_thick_frame(style: u32) -> bool { style & WS_THICKFRAME != 0 && style & (WS_DLGFRAME | WS_BORDER) != WS_DLGFRAME }
const fn has_dialog_frame(style: u32, ex_style: u32) -> bool {
    ex_style & WS_EX_DLGMODALFRAME != 0 || (style & WS_DLGFRAME != 0 && style & WS_THICKFRAME == 0)
}
const fn has_thin_frame(style: u32) -> bool { style & WS_BORDER != 0 || style & (WS_CHILD | WS_POPUP) == 0 }

/// What one screen point of a window takes before its caption: its client
/// area, a sizing border (corners reach `size` along each edge), or the thin
/// or dialog border. `None` is a point inside the frame and outside the
/// client area. # C: O(1)
pub fn border_hit(window: WindowRect, client: WindowRect, style: u32, ex_style: u32, m: HitMetrics, x: i32, y: i32) -> Option<i16> {
    let inside = |r: WindowRect| x >= r.left && x < r.right && y >= r.top && y < r.bottom;
    if !inside(window) { return Some(HTNOWHERE); }
    if inside(client) { return Some(HTCLIENT); }
    let shrink = |(cx, cy): (i32, i32)| WindowRect { left: window.left + cx, top: window.top + cy, right: window.right - cx, bottom: window.bottom - cy };
    if has_thick_frame(style) {
        let r = shrink(m.frame);
        if inside(r) { return None; }
        let (cx, cy) = m.size;
        let corner = |low: bool, high: bool, near: i16, far: i16, edge: i16| if low { near } else if high { far } else { edge };
        return Some(if y < r.top { corner(x < r.left + cx, x >= r.right - cx, HTTOPLEFT, HTTOPRIGHT, HTTOP) }
            else if y >= r.bottom { corner(x < r.left + cx, x >= r.right - cx, HTBOTTOMLEFT, HTBOTTOMRIGHT, HTBOTTOM) }
            else if x < r.left { corner(y < r.top + cy, y >= r.bottom - cy, HTTOPLEFT, HTBOTTOMLEFT, HTLEFT) }
            else { corner(y < r.top + cy, y >= r.bottom - cy, HTTOPRIGHT, HTBOTTOMRIGHT, HTRIGHT) });
    }
    let r = if has_dialog_frame(style, ex_style) { shrink(m.dlg_frame) } else if has_thin_frame(style) { shrink(m.border) } else { window };
    if inside(r) { None } else { Some(HTBORDER) }
}

/// Default `WM_NCHITTEST` of one window, for the frame it draws itself (`style`
/// and `ex_style` after `own_styles`): client, borders, menu bar, vertical
/// bar, horizontal bar or the size box between them, else nowhere. The
/// caption is not tested: no caption band is reserved (KI-0812).
/// # C: O(1)
#[allow(clippy::too_many_arguments)]
pub fn nonclient_hit(window: WindowRect, client: WindowRect, style: u32, ex_style: u32, has_menu: bool, m: HitMetrics, bars: ScrollBand,
    x: i32, y: i32) -> i16 {
    if let Some(hit) = border_hit(window, client, style, ex_style, m, x, y) { return hit; }
    if let Some(hit) = menu_bar_hit_test(client.left, client.top, client.right, has_menu, x, y) { return hit; }
    if let Some(hit) = scroll_bar_hit_test(client, style, ex_style, bars.cx, bars.cy, x, y) { return hit; }
    HTNOWHERE
}

#[cfg(test)]
#[path = "tests/nonclient_frame.rs"]
mod tests;
