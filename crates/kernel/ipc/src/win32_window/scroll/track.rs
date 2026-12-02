//! Scrollbar pointer tracking: bar geometry, hit test, thumb value and the
//! owner effects one mouse or timer event asks for. One tracker per process,
//! as the reference keeps one tracking record; `track_owner.rs` holds it.
use alloc::vec::Vec;
use super::{ScrollState, SB_CTL};
use crate::win32_gdi::{dragged_thumb_pos, muldiv, scrollbar_layout, ScrollLayout, ScrollMetrics};
use crate::win32_window::{WindowId, WindowRect};
use crate::win32_window::mouse_track::{MouseTracking, TME_LEAVE, TME_NONCLIENT};
use crate::win32_window::styles::WS_TABSTOP;
use crate::win32_window::{WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_SYSTIMER};
use crate::win32_window::hardware::WM_NCMOUSEMOVE;

/// Messages a scrollbar control hands to its tracker outside a press: button
/// up, client and nonclient move and leave, and the auto-repeat timer.
pub const TRACK_MESSAGES: [u32; 6] = [WM_LBUTTONUP, WM_MOUSEMOVE, WM_MOUSELEAVE, WM_NCMOUSEMOVE, WM_NCMOUSELEAVE, WM_SYSTIMER];

pub const WM_MOUSELEAVE: u32 = 0x02a3;
pub const WM_NCMOUSELEAVE: u32 = 0x02a2;
pub const WM_HSCROLL: u32 = 0x0114;
pub const WM_VSCROLL: u32 = 0x0115;
pub const SB_LINEUP: u64 = 0;
pub const SB_LINEDOWN: u64 = 1;
pub const SB_PAGEUP: u64 = 2;
pub const SB_PAGEDOWN: u64 = 3;
pub const SB_THUMBPOSITION: u64 = 4;
pub const SB_THUMBTRACK: u64 = 5;
pub const SB_ENDSCROLL: u64 = 8;
/// System-timer id of the auto-repeat timer.
pub const SCROLL_TIMER: u64 = 0;
/// Delay before the first repeat, then between repeats, in ms.
pub const SCROLL_FIRST_DELAY: u32 = 200;
pub const SCROLL_REPEAT_DELAY: u32 = 50;
const SCROLL_MIN_THUMB: i32 = 17;
const BASE_DPI: i32 = 96;
const SBS_VERT: u32 = 0x0001;
const SBS_SIZEBOX: u32 = 0x0008;
const SBS_SIZEGRIP: u32 = 0x0010;

/// Part of a bar under a point (`SCROLL_HITTEST` numbering).
#[repr(u32)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum ScrollHit { #[default] Nowhere = 0, TopArrow = 1, TopRect = 2, Thumb = 3, BottomRect = 4, BottomArrow = 5 }

/// Bar rectangle in drawing coordinates (client for SB_CTL, window-relative
/// for SB_HORZ/SB_VERT) and its committed-position layout.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct BarGeometry { pub rect: WindowRect, pub vertical: bool, pub arrow_size: i32, pub thumb_pos: i32, pub thumb_size: i32 }

/// `SCROLL_TRACKING_INFO`: the record the drawing callback receives.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct TrackingInfo { pub win: Option<WindowId>, pub bar: i32, pub thumb_pos: i32, pub thumb_val: i32, pub vertical: bool, pub hit: ScrollHit }

/// Process-wide tracking state; `moving_thumb` is whether a dragged thumb is drawn.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ScrollTracker {
    pub info: TrackingInfo, pub moving_thumb: bool, timer_running: bool,
    prev_pt: (i32, i32), track_thumb_pos: i32, last_click_pos: i32, last_mouse_pos: i32,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ScrollEvent { ButtonDown, ButtonUp, MouseMove, MouseLeave, NcMouseMove, NcMouseLeave, Timer }

impl ScrollEvent {
    /// Messages a scrollbar routes to its tracker. # C: O(1)
    pub const fn from_message(message: u32) -> Option<Self> {
        Some(match message {
            WM_LBUTTONDOWN => Self::ButtonDown, WM_LBUTTONUP => Self::ButtonUp, WM_MOUSEMOVE => Self::MouseMove,
            WM_MOUSELEAVE => Self::MouseLeave, WM_NCMOUSEMOVE => Self::NcMouseMove, WM_NCMOUSELEAVE => Self::NcMouseLeave,
            WM_SYSTIMER => Self::Timer, _ => return None,
        })
    }
}

/// What one event needs besides the tracker. `metric` is SM_CXVSCROLL.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct EventInput {
    pub bar: i32, pub geometry: BarGeometry, pub state: ScrollState, pub metric: i32, pub dpi: u32,
    pub style: u32, pub captured: bool, pub focused: bool, pub painted: bool,
}

/// Owner work, in the order the reference performs it.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ScrollEffect {
    HideCaret, ShowCaret, SetCapture, ReleaseCapture, SetFocus,
    /// Arm leave tracking when the thread is not already tracking it here.
    TrackLeave { nonclient: bool },
    /// Draw with `hit`; `info`/`moving` are the tracker at draw time.
    Draw { hit: ScrollHit, arrows: bool, interior: bool, info: TrackingInfo, moving: bool },
    /// WM_HSCROLL/WM_VSCROLL to the owner (parent for SB_CTL, else the window).
    Notify { message: u32, wparam: u64 },
    SetTimer { delay: u32 }, KillTimer,
}

/// Committed-position geometry: a tracked thumb does not move the hit areas.
/// # C: O(1)
pub fn bar_geometry(rect: WindowRect, vertical: bool, state: ScrollState, metric: i32, dpi: u32) -> BarGeometry {
    let length = if vertical { rect.bottom - rect.top } else { rect.right - rect.left };
    let ScrollLayout { arrow_size, thumb_pos, thumb_size } = scrollbar_layout(length, state, ScrollMetrics { arrow_size: metric, dpi })
        .unwrap_or(ScrollLayout { arrow_size: 0, thumb_pos: 0, thumb_size: 0 });
    BarGeometry { rect, vertical, arrow_size, thumb_pos, thumb_size }
}

/// Bar rectangle of SB_HORZ/SB_VERT from the window-relative client rectangle,
/// or SB_CTL's client rectangle with its SBS_VERT orientation. # C: O(1)
pub fn bar_rect(bar: i32, client: WindowRect, style: u32, ex_style: u32, cx: i32, cy: i32) -> Option<(WindowRect, bool)> {
    const WS_EX_LEFTSCROLLBAR: u32 = 0x0000_4000;
    let mut rect = client;
    match bar {
        super::SB_HORZ => { rect.top = rect.bottom; rect.bottom = rect.bottom.checked_add(cy)?; Some((rect, false)) }
        super::SB_VERT => {
            if ex_style & WS_EX_LEFTSCROLLBAR != 0 { rect.right = rect.left; rect.left = rect.left.checked_sub(cx)?; }
            else { rect.left = rect.right; rect.right = rect.right.checked_add(cx)?; }
            Some((rect, true))
        }
        SB_CTL => Some((rect, style & SBS_VERT != 0)),
        _ => None,
    }
}

fn in_rect(rect: WindowRect, pt: (i32, i32)) -> bool { pt.0 >= rect.left && pt.0 < rect.right && pt.1 >= rect.top && pt.1 < rect.bottom }

/// The bar padded so a drag may leave it and still count as inside. # C: O(1)
pub fn point_in_scroll_rect(rect: WindowRect, pt: (i32, i32), vertical: bool) -> bool {
    let (dx, dy) = if vertical { let w = rect.right - rect.left; (w * 8, w * 2) } else { let h = rect.bottom - rect.top; (h * 2, h * 8) };
    in_rect(WindowRect { left: rect.left - dx, top: rect.top - dy, right: rect.right + dx, bottom: rect.bottom + dy }, pt)
}

/// Bar hit test (not WM_NCHITTEST). # C: O(1)
pub fn hit_test(g: &BarGeometry, pt: (i32, i32), dragging: bool) -> ScrollHit {
    if (dragging && !point_in_scroll_rect(g.rect, pt, g.vertical)) || !in_rect(g.rect, pt) { return ScrollHit::Nowhere; }
    let (at, start, end) = if g.vertical { (pt.1, g.rect.top, g.rect.bottom) } else { (pt.0, g.rect.left, g.rect.right) };
    if at < start + g.arrow_size { return ScrollHit::TopArrow; }
    if at >= end - g.arrow_size { return ScrollHit::BottomArrow; }
    if g.thumb_pos == 0 { return ScrollHit::TopRect; }
    let at = at - start;
    if at < g.thumb_pos { return ScrollHit::TopRect; }
    if at >= g.thumb_pos + g.thumb_size { return ScrollHit::BottomRect; }
    ScrollHit::Thumb
}

/// Scroll position of a thumb `pos` pixels from the bar start. # C: O(1)
pub fn thumb_value(g: &BarGeometry, state: ScrollState, metric: i32, dpi: u32, pos: i32) -> i32 {
    let mut pixels = if g.vertical { g.rect.bottom - g.rect.top } else { g.rect.right - g.rect.left };
    pixels -= 2 * metric;
    if pixels <= 0 { return state.min; }
    let thumb = if state.page != 0 {
        muldiv(pixels, state.page, state.max.wrapping_sub(state.min).wrapping_add(1)).max(muldiv(SCROLL_MIN_THUMB, dpi as i32, BASE_DPI))
    } else { metric };
    pixels -= thumb;
    if pixels <= 0 { return state.min; }
    let pos = (pos - metric).max(0).min(pixels);
    let range = if state.page == 0 { state.max.wrapping_sub(state.min) } else { state.max.wrapping_sub(state.min).wrapping_sub(state.page).wrapping_add(1) };
    state.min.wrapping_add(muldiv(pos, range, pixels))
}

/// Thumb pixel offset to draw: the dragged one, kept between the arrows. # C: O(1)
pub fn drawn_thumb_pos(g: &BarGeometry, info: TrackingInfo, moving: bool, window: WindowId, bar: i32) -> i32 {
    let Some(pos) = dragged_thumb(info, moving, window, bar) else { return g.thumb_pos; };
    let length = if g.vertical { g.rect.bottom - g.rect.top } else { g.rect.right - g.rect.left };
    dragged_thumb_pos(length, ScrollLayout { arrow_size: g.arrow_size, thumb_pos: g.thumb_pos, thumb_size: g.thumb_size }, pos)
}

/// The unclamped pixel offset of the thumb being dragged on this bar, if it
/// is the one drawn moving. # C: O(1)
pub fn dragged_thumb(info: TrackingInfo, moving: bool, window: WindowId, bar: i32) -> Option<i32> {
    (moving && info.win == Some(window) && info.bar == bar).then_some(info.thumb_pos)
}

/// Part drawn pressed: only the tracked part of a captured bar. # C: O(1)
pub fn pressed_part(hit: ScrollHit, info: TrackingInfo, vertical: bool, captured: bool) -> ScrollHit {
    if captured && vertical == info.vertical && hit == info.hit { hit } else { ScrollHit::Nowhere }
}

/// Whether leave tracking must be armed for `window`. # C: O(1)
pub fn leave_needs_arm(record: MouseTracking, window: WindowId, nonclient: bool) -> bool {
    let want = if nonclient { TME_NONCLIENT | TME_LEAVE } else { TME_LEAVE };
    record.flags & want != want || record.hwnd != Some(window)
}

/// `MAKEWPARAM(code, value)`. # C: O(1)
pub const fn scroll_wparam(code: u64, value: i32) -> u64 { code | ((value as u16 as u64) << 16) }

impl ScrollTracker {
    /// One mouse or timer event on `window`'s bar, `pt` in drawing coordinates.
    /// # C: O(1)
    pub fn event(&mut self, window: WindowId, event: ScrollEvent, mut pt: (i32, i32), input: &EventInput) -> Vec<ScrollEffect> {
        use ScrollEvent::*;
        use ScrollEffect as E;
        let mut fx = Vec::new();
        if self.info.hit == ScrollHit::Nowhere && !matches!(event, ButtonDown | MouseMove | MouseLeave | NcMouseMove | NcMouseLeave) { return fx; }
        if input.bar == SB_CTL && input.style & (SBS_SIZEGRIP | SBS_SIZEBOX) != 0 {
            match event {
                ButtonDown => { fx.push(E::HideCaret); fx.push(E::SetCapture); self.prev_pt = pt; self.info.hit = ScrollHit::Thumb; }
                MouseMove => self.prev_pt = pt,
                ButtonUp => { fx.push(E::ReleaseCapture); self.info.hit = ScrollHit::Nowhere; if input.focused { fx.push(E::ShowCaret); } }
                _ => {}
            }
            return fx;
        }
        let g = input.geometry;
        let vertical = g.vertical;
        let dragging = vertical == self.info.vertical && input.captured;
        let hit = match event {
            ButtonDown => {
                fx.push(E::HideCaret);
                self.info.vertical = vertical;
                self.info.hit = hit_test(&g, pt, false);
                self.last_click_pos = if vertical { pt.1 - g.rect.top } else { pt.0 - g.rect.left };
                self.last_mouse_pos = self.last_click_pos;
                self.track_thumb_pos = g.thumb_pos;
                self.prev_pt = pt;
                if input.bar == SB_CTL && input.style & WS_TABSTOP != 0 { fx.push(E::SetFocus); }
                fx.push(E::SetCapture);
                self.info.hit
            }
            MouseMove | NcMouseMove => {
                let hit = hit_test(&g, pt, dragging);
                self.prev_pt = pt;
                let nonclient = event == NcMouseMove;
                if (input.bar == SB_CTL) != nonclient { fx.push(E::TrackLeave { nonclient }); }
                hit
            }
            NcMouseLeave => { if input.bar == SB_CTL { return fx; } ScrollHit::Nowhere }
            MouseLeave => { if input.bar != SB_CTL { return fx; } ScrollHit::Nowhere }
            ButtonUp => { fx.push(E::ReleaseCapture); if input.focused { fx.push(E::ShowCaret); } ScrollHit::Nowhere }
            Timer => { pt = self.prev_pt; hit_test(&g, pt, false) }
        };
        let message = if vertical { WM_VSCROLL } else { WM_HSCROLL };
        let line = |code| (code, true, false);
        let page = |code| (code, false, true);
        let repeat = match self.info.hit {
            ScrollHit::Nowhere => {
                if matches!(event, MouseMove | MouseLeave) || (matches!(event, NcMouseMove | NcMouseLeave) && input.painted) {
                    fx.push(self.draw(hit, true, true));
                }
                None
            }
            ScrollHit::TopArrow => Some(line(SB_LINEUP)),
            ScrollHit::TopRect => Some(page(SB_PAGEUP)),
            ScrollHit::BottomRect => Some(page(SB_PAGEDOWN)),
            ScrollHit::BottomArrow => Some(line(SB_LINEDOWN)),
            ScrollHit::Thumb => {
                match event {
                    ButtonDown => {
                        self.info.win = Some(window);
                        self.info.bar = input.bar;
                        self.info.thumb_pos = self.track_thumb_pos + self.last_mouse_pos - self.last_click_pos;
                        self.info.thumb_val = thumb_value(&g, input.state, input.metric, input.dpi, self.info.thumb_pos);
                        if !self.moving_thumb { self.moving_thumb = true; fx.push(self.draw(hit, false, true)); }
                    }
                    ButtonUp => fx.push(self.draw(ScrollHit::Nowhere, false, true)),
                    MouseMove => {
                        let pos = if !point_in_scroll_rect(g.rect, pt, vertical) { self.last_click_pos } else {
                            let x = pt.0.clamp(g.rect.left, g.rect.right.max(g.rect.left));
                            let y = pt.1.clamp(g.rect.top, g.rect.bottom.max(g.rect.top));
                            if vertical { y - g.rect.top } else { x - g.rect.left }
                        };
                        if pos != self.last_mouse_pos || !self.moving_thumb {
                            self.last_mouse_pos = pos;
                            self.info.thumb_pos = self.track_thumb_pos + pos - self.last_click_pos;
                            self.info.thumb_val = thumb_value(&g, input.state, input.metric, input.dpi, self.info.thumb_pos);
                            fx.push(E::Notify { message, wparam: scroll_wparam(SB_THUMBTRACK, self.info.thumb_val) });
                            self.moving_thumb = true;
                            fx.push(self.draw(hit, false, true));
                        }
                    }
                    _ => {}
                }
                None
            }
        };
        if let Some((code, arrows, interior)) = repeat {
            fx.push(self.draw(hit, arrows, interior));
            self.update_timer(hit, event, message, code, &mut fx);
        }
        let dragged = || thumb_value(&g, input.state, input.metric, input.dpi, self.track_thumb_pos + self.last_mouse_pos - self.last_click_pos);
        if event == ButtonDown && hit == ScrollHit::Thumb {
            fx.push(E::Notify { message, wparam: scroll_wparam(SB_THUMBTRACK, dragged()) });
        }
        if event == ButtonUp {
            let tracked = self.info.hit;
            self.info.hit = ScrollHit::Nowhere;
            if tracked == ScrollHit::Thumb { fx.push(E::Notify { message, wparam: scroll_wparam(SB_THUMBPOSITION, dragged()) }); }
            fx.push(E::Notify { message, wparam: SB_ENDSCROLL });
            self.info.win = None;
            self.moving_thumb = false;
            self.timer_running = false;
            fx.push(self.draw(ScrollHit::Nowhere, true, true));
        }
        fx
    }

    fn draw(&self, hit: ScrollHit, arrows: bool, interior: bool) -> ScrollEffect {
        ScrollEffect::Draw { hit, arrows, interior, info: self.info, moving: self.moving_thumb }
    }

    /// Notify and (re)arm auto-repeat while the pointer stays on the pressed part.
    fn update_timer(&mut self, hit: ScrollHit, event: ScrollEvent, message: u32, code: u64, fx: &mut Vec<ScrollEffect>) {
        if hit != self.info.hit { self.timer_running = false; fx.push(ScrollEffect::KillTimer); return; }
        if self.timer_running && !matches!(event, ScrollEvent::ButtonDown | ScrollEvent::Timer) { return; }
        fx.push(ScrollEffect::Notify { message, wparam: code });
        self.timer_running = true;
        fx.push(ScrollEffect::SetTimer { delay: if event == ScrollEvent::ButtonDown { SCROLL_FIRST_DELAY } else { SCROLL_REPEAT_DELAY } });
    }
}
