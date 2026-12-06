//! What a window manager is told about a managed top level beyond its frame
//! decision (`managed`): whether it covers its monitor or is maximized, and
//! which decorations its style asks for. The rules are the X11 display
//! driver's of the reference: a top level whose rectangle covers the monitor
//! it lies on is fullscreen (maximized instead when it also has a caption and
//! WS_MAXIMIZE); a maximized one otherwise; decorations come from the caption
//! and its boxes, none for a tool or layered window.
use super::{u32_at, Error, Monitor, Rect};

pub const WS_MINIMIZE: u32 = 0x2000_0000;
pub const WS_MAXIMIZE: u32 = 0x0100_0000;
pub const WS_CAPTION: u32 = super::managed::WS_CAPTION;
pub const WS_SYSMENU: u32 = super::managed::WS_SYSMENU;
pub const WS_MINIMIZEBOX: u32 = 0x0002_0000;
pub const WS_MAXIMIZEBOX: u32 = 0x0001_0000;
pub const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
pub const WS_EX_LAYERED: u32 = 0x0008_0000;

/// `state` bits.
pub const FULLSCREEN: u32 = 1;
pub const MAXIMIZED: u32 = 2;
/// `_MOTIF_WM_HINTS` decoration bits.
pub const MWM_DECOR_BORDER: u32 = 0x02;
pub const MWM_DECOR_TITLE: u32 = 0x08;
pub const MWM_DECOR_MENU: u32 = 0x10;
pub const MWM_DECOR_MINIMIZE: u32 = 0x20;
pub const MWM_DECOR_MAXIMIZE: u32 = 0x40;
/// `_MOTIF_WM_HINTS` flags word: the decorations field is meaningful.
pub const MWM_HINTS_DECORATIONS: u32 = 2;
pub const PAYLOAD_BYTES: usize = 8;

/// One managed top level's window-manager state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WmState { pub state: u32, pub decorations: u32 }

impl WmState {
    /// u32 state, u32 decorations. # C: O(1)
    pub fn encode(self) -> [u8; PAYLOAD_BYTES] {
        let mut out = [0u8; PAYLOAD_BYTES];
        out[..4].copy_from_slice(&self.state.to_le_bytes());
        out[4..].copy_from_slice(&self.decorations.to_le_bytes());
        out
    }
    /// Unknown state or decoration bits are refused. # C: O(1)
    pub fn decode(p: &[u8]) -> Result<Self, Error> {
        if p.len() != PAYLOAD_BYTES { return Err(Error::Length); }
        let value = Self { state: u32_at(p, 0)?, decorations: u32_at(p, 4)? };
        let decorations = MWM_DECOR_BORDER | MWM_DECOR_TITLE | MWM_DECOR_MENU | MWM_DECOR_MINIMIZE | MWM_DECOR_MAXIMIZE;
        if value.state & !(FULLSCREEN | MAXIMIZED) != 0 || value.decorations & !decorations != 0 { return Err(Error::Payload); }
        Ok(value)
    }
}

/// Decorations a style asks a window manager for. # C: O(1)
pub fn decorations(style: u32, ex_style: u32) -> u32 {
    if ex_style & (WS_EX_TOOLWINDOW | WS_EX_LAYERED) != 0 { return 0; }
    if style & WS_CAPTION != WS_CAPTION { return 0; }
    let mut out = MWM_DECOR_TITLE | MWM_DECOR_BORDER;
    if style & WS_SYSMENU != 0 { out |= MWM_DECOR_MENU; }
    if style & WS_MINIMIZEBOX != 0 { out |= MWM_DECOR_MINIMIZE; }
    if style & WS_MAXIMIZEBOX != 0 { out |= MWM_DECOR_MAXIMIZE; }
    out
}

fn intersection(a: Rect, b: Rect) -> i64 {
    let (left, top) = (i64::from(a.x).max(i64::from(b.x)), i64::from(a.y).max(i64::from(b.y)));
    let right = (i64::from(a.x) + i64::from(a.width)).min(i64::from(b.x) + i64::from(b.width));
    let bottom = (i64::from(a.y) + i64::from(a.height)).min(i64::from(b.y) + i64::from(b.height));
    if right <= left || bottom <= top { 0 } else { (right - left) * (bottom - top) }
}

/// The monitor a rectangle lies on: the one it overlaps most, else the
/// first (primary). # C: O(N_monitors)
fn monitor_of(rect: Rect, monitors: &[Monitor]) -> Option<Rect> {
    monitors.iter().map(|monitor| monitor.monitor).max_by_key(|monitor| intersection(rect, *monitor))
        .filter(|monitor| intersection(rect, *monitor) > 0).or_else(|| monitors.first().map(|monitor| monitor.monitor))
}

/// Whether `rect` covers `monitor`. # C: O(1)
fn covers(rect: Rect, monitor: Rect) -> bool {
    i64::from(rect.x) <= i64::from(monitor.x) && i64::from(rect.y) <= i64::from(monitor.y)
        && i64::from(rect.x) + i64::from(rect.width) >= i64::from(monitor.x) + i64::from(monitor.width)
        && i64::from(rect.y) + i64::from(rect.height) >= i64::from(monitor.y) + i64::from(monitor.height)
}

/// The state of a top level with `style`/`ex_style` at screen rectangle
/// `rect` on `monitors`. # C: O(N_monitors)
pub fn decide(style: u32, ex_style: u32, rect: Rect, monitors: &[Monitor]) -> WmState {
    let fullscreen = monitor_of(rect, monitors).is_some_and(|monitor| covers(rect, monitor));
    let state = if fullscreen {
        if style & WS_MAXIMIZE != 0 && style & WS_CAPTION == WS_CAPTION { MAXIMIZED }
        else if style & WS_MINIMIZE == 0 { FULLSCREEN } else { 0 }
    } else if style & WS_MAXIMIZE != 0 { MAXIMIZED } else { 0 };
    WmState { state, decorations: decorations(style, ex_style) }
}
