//! MINMAXINFO: the default a window starts from, the adaptation to its
//! monitor after the application answered WM_GETMINMAXINFO, the tracking
//! clamp the default WM_WINDOWPOSCHANGING and creation apply, and the slot a
//! minimized window takes.
use ipc::win32_window::{WindowRect, NO_POINT};

const WS_CHILD: u32 = 0x4000_0000;
const WS_CAPTION: u32 = 0x00c0_0000;
const WS_BORDER: u32 = 0x0080_0000;
const WS_DLGFRAME: u32 = 0x0040_0000;
const WS_MAXIMIZEBOX: u32 = 0x0001_0000;
/// MINIMIZEDMETRICS arrangement bits: start at the right, start at the top,
/// and stack vertically.
const ARW_STARTRIGHT: i32 = 0x1;
const ARW_STARTTOP: i32 = 0x2;
const ARW_UP: i32 = 0x4;
/// MINMAXINFO is five POINTs.
pub(crate) const MINMAXINFO_BYTES: usize = 40;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct MinMaxInfo {
    pub reserved: (i32, i32), pub max_size: (i32, i32), pub max_position: (i32, i32),
    pub min_track: (i32, i32), pub max_track: (i32, i32),
}

impl MinMaxInfo {
    /// # C: O(1)
    pub(crate) fn encode(self) -> [u8; MINMAXINFO_BYTES] {
        let mut out = [0; MINMAXINFO_BYTES];
        let points = [self.reserved, self.max_size, self.max_position, self.min_track, self.max_track];
        for (i, (x, y)) in points.iter().enumerate() {
            out[i * 8..i * 8 + 4].copy_from_slice(&x.to_le_bytes());
            out[i * 8 + 4..i * 8 + 8].copy_from_slice(&y.to_le_bytes());
        }
        out
    }
    /// # C: O(1)
    pub(crate) fn decode(bytes: &[u8; MINMAXINFO_BYTES]) -> Self {
        let at = |i: usize| i32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap());
        let point = |n: usize| (at(n * 2), at(n * 2 + 1));
        Self { reserved: point(0), max_size: point(1), max_position: point(2), min_track: point(3), max_track: point(4) }
    }
}

/// What the default MINMAXINFO is computed from. `frame` is the parent's
/// client rectangle grown by the window's frame (`adjusted_style`); the track
/// sizes are SM_CXMINTRACK/SM_CYMINTRACK and SM_CXMAXTRACK/SM_CYMAXTRACK.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MinMaxInputs {
    pub style: u32, pub window: WindowRect, pub frame: WindowRect,
    pub min_track: (i32, i32), pub max_track: (i32, i32), pub max_pos: (i32, i32),
}

/// A full caption frames with the dialog frame alone. # C: O(1)
pub(crate) fn adjusted_style(style: u32) -> u32 {
    if style & WS_CAPTION == WS_CAPTION { style & !WS_BORDER } else { style }
}

/// The default MINMAXINFO and the frame insets it was computed with.
/// # C: O(1)
pub(crate) fn default_min_max(i: &MinMaxInputs) -> (MinMaxInfo, (i32, i32)) {
    let inc = (i.frame.left.saturating_neg(), i.frame.top.saturating_neg());
    let min_track = if i.style & (WS_DLGFRAME | WS_BORDER) != 0 { i.min_track }
        else { (inc.0.saturating_mul(2), inc.1.saturating_mul(2)) };
    let max_position = if i.max_pos != NO_POINT { i.max_pos } else { (inc.0.saturating_neg(), inc.1.saturating_neg()) };
    (MinMaxInfo { reserved: (i.window.left, i.window.top),
        max_size: (i.frame.right.saturating_sub(i.frame.left), i.frame.bottom.saturating_sub(i.frame.top)),
        max_position, min_track, max_track: i.max_track }, inc)
}

/// A maximized size or position the application left at the primary-monitor
/// default moves to the window's own monitor; the maximum tracking size is
/// never below the minimum. # C: O(1)
pub(crate) fn adapt_min_max(mut info: MinMaxInfo, inc: (i32, i32), maximized: WindowRect, primary: WindowRect) -> MinMaxInfo {
    let grow = |extent: i32, by: i32| extent.saturating_add(by.saturating_mul(2));
    if info.max_size == (grow(primary.right - primary.left, inc.0), grow(primary.bottom - primary.top, inc.1)) {
        info.max_size = (grow(maximized.right - maximized.left, inc.0), grow(maximized.bottom - maximized.top, inc.1));
    }
    if info.max_position == (inc.0.saturating_neg(), inc.1.saturating_neg()) {
        info.max_position = (maximized.left.saturating_sub(inc.0), maximized.top.saturating_sub(inc.1));
    }
    info.max_track = (info.max_track.0.max(info.min_track.0), info.max_track.1.max(info.min_track.1));
    info
}

/// The rectangle a window maximizes into: the work area for a top-level
/// window with a full caption and a maximize box, else the whole monitor.
/// # C: O(1)
pub(crate) fn maximized_rect(style: u32, monitor: WindowRect, work: WindowRect) -> WindowRect {
    if style & WS_MAXIMIZEBOX != 0 && style & WS_CAPTION == WS_CAPTION && style & WS_CHILD == 0 { work } else { monitor }
}

/// The maximized rectangle MINMAXINFO names. # C: O(1)
pub(crate) fn maximized_window(info: &MinMaxInfo) -> WindowRect {
    let (x, y) = info.max_position;
    WindowRect { left: x, top: y, right: x.saturating_add(info.max_size.0), bottom: y.saturating_add(info.max_size.1) }
}

/// Clamp a size to the tracking limits: never above the maximum, and never
/// below the minimum unless the window is minimized. # C: O(1)
pub(crate) fn clamp_track(size: (i32, i32), info: &MinMaxInfo, minimized: bool) -> (i32, i32) {
    let (mut cx, mut cy) = (size.0.min(info.max_track.0), size.1.min(info.max_track.1));
    if !minimized { cx = cx.max(info.min_track.0); cy = cy.max(info.min_track.1); }
    (cx, cy)
}

/// MINIMIZEDMETRICS gaps and arrangement in pixels.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Arrangement { pub horz_gap: i32, pub vert_gap: i32, pub arrange: i32 }

fn first_slot(parent: WindowRect, m: Arrangement, size: (i32, i32)) -> (i32, i32) {
    let x = if m.arrange & ARW_STARTRIGHT != 0 { parent.right - m.horz_gap - size.0 } else { parent.left + m.horz_gap };
    let y = if m.arrange & ARW_STARTTOP != 0 { parent.top + m.vert_gap } else { parent.bottom - m.vert_gap - size.1 };
    (x, y)
}

fn next_slot(parent: WindowRect, m: Arrangement, size: (i32, i32), pos: &mut (i32, i32)) {
    let (width, height) = size;
    if m.arrange & ARW_UP != 0 {
        let next = if m.arrange & ARW_STARTTOP != 0 {
            pos.1 += height + m.vert_gap;
            let wrap = pos.1 + height > parent.bottom; if wrap { pos.1 = parent.top + m.vert_gap; } wrap
        } else {
            pos.1 -= height + m.vert_gap;
            let wrap = pos.1 < parent.top; if wrap { pos.1 = parent.bottom - m.vert_gap - height; } wrap
        };
        if next { if m.arrange & ARW_STARTRIGHT != 0 { pos.0 -= width + m.horz_gap; } else { pos.0 += width + m.horz_gap; } }
    } else {
        let next = if m.arrange & ARW_STARTRIGHT != 0 {
            pos.0 -= width + m.horz_gap;
            let wrap = pos.0 < parent.left; if wrap { pos.0 = parent.right - m.horz_gap - width; } wrap
        } else {
            pos.0 += width + m.horz_gap;
            let wrap = pos.0 + width > parent.right; if wrap { pos.0 = parent.left + m.horz_gap; } wrap
        };
        if next { if m.arrange & ARW_STARTTOP != 0 { pos.1 += height + m.vert_gap; } else { pos.1 -= height + m.vert_gap; } }
    }
}

fn overlaps(a: WindowRect, b: &WindowRect) -> bool {
    a.left.max(b.left) < a.right.min(b.right) && a.top.max(b.top) < a.bottom.min(b.bottom)
}

/// Where a minimized window goes: `point` when it already fits inside
/// `parent`, else the first arrangement slot no other visible minimized
/// sibling (`occupied`, parent coordinates) overlaps. The walk is bounded by
/// the slots the occupied rectangles can cover; past that it keeps the last
/// slot. # C: O(N_occupied²)
pub(crate) fn minimized_pos(point: (i32, i32), parent: WindowRect, size: (i32, i32), m: Arrangement, occupied: &[WindowRect]) -> (i32, i32) {
    if point.0 >= parent.left && point.0.saturating_add(size.0) < parent.right
        && point.1 >= parent.top && point.1.saturating_add(size.1) < parent.bottom { return point; }
    let mut pos = first_slot(parent, m, size);
    for _ in 0..occupied.len().saturating_mul(4).saturating_add(1) {
        let slot = WindowRect { left: pos.0, top: pos.1, right: pos.0 + size.0, bottom: pos.1 + size.1 };
        if !occupied.iter().any(|r| overlaps(slot, r)) { break; }
        next_slot(parent, m, size, &mut pos);
    }
    pos
}

/// One monitor's rectangle and work area.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Screen { pub monitor: WindowRect, pub work: WindowRect }

/// The monitor a window is on: the one it overlaps most, else the primary
/// (the first). # C: O(N_monitors)
pub(crate) fn screen_for(rect: WindowRect, screens: &[Screen]) -> Option<Screen> {
    let area = |s: &Screen| {
        let w = (s.monitor.right.min(rect.right) as i64 - s.monitor.left.max(rect.left) as i64).max(0);
        let h = (s.monitor.bottom.min(rect.bottom) as i64 - s.monitor.top.max(rect.top) as i64).max(0);
        w * h
    };
    let best = screens.iter().copied().max_by_key(|s| area(s)).filter(|s| area(s) > 0);
    best.or_else(|| screens.first().copied())
}
