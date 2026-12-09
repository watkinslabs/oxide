//! The process scroll tracker and the window facts one tracking event reads.
use alloc::vec::Vec;
use super::track::{bar_geometry, bar_rect, BarGeometry, EventInput, ScrollEffect, ScrollEvent, ScrollTracker};
use super::{ScrollError, ScrollInfo, ScrollState, SB_CTL, SIF_TRACKPOS, SCROLLINFO_BYTES};
use crate::win32_window::{WindowId, WindowManager, WindowRect};

impl WindowManager {
    /// # C: O(1)
    pub fn scroll_tracker(&self) -> ScrollTracker { self.scroll_track }

    /// Client rectangle in the coordinates a bar is drawn in: client for
    /// SB_CTL, window-relative for the nonclient bars. # C: O(N_windows)
    fn scroll_client(&self, window: WindowId, bar: i32) -> Option<WindowRect> {
        if bar == SB_CTL { return self.client_rect(window); }
        let outer = self.rect(window)?;
        let client = self.client_rect_raw(window)?;
        Some(WindowRect { left: client.left - outer.left, top: client.top - outer.top,
            right: client.right - outer.left, bottom: client.bottom - outer.top })
    }

    /// Bar geometry at the committed position, and the bar's state.
    /// `cx`/`cy` are SM_CXVSCROLL/SM_CYHSCROLL. # C: O(N_windows)
    pub fn scroll_bar_geometry(&self, window: WindowId, bar: i32, cx: i32, cy: i32, dpi: u32) -> Result<(BarGeometry, ScrollState), ScrollError> {
        let record = self.get(window).ok_or(ScrollError::InvalidWindow)?;
        let state = self.owned_scroll_state(window, bar)?;
        let client = self.scroll_client(window, bar).ok_or(ScrollError::InvalidWindow)?;
        let (rect, vertical) = bar_rect(bar, client, record.style, record.ex_style, cx, cy).ok_or(ScrollError::InvalidBar)?;
        Ok((bar_geometry(rect, vertical, state, cx, dpi), state))
    }

    /// A screen point in the bar's drawing coordinates. # C: O(N_windows)
    pub fn scroll_point_from_screen(&self, window: WindowId, bar: i32, screen: (i32, i32)) -> Option<(i32, i32)> {
        let (x, y) = self.client_screen_origin(window).ok()?;
        let (x, y) = (screen.0.checked_sub(x)?, screen.1.checked_sub(y)?);
        if bar == SB_CTL { return Some((x, y)); }
        let outer = self.rect(window)?;
        let client = self.client_rect_raw(window)?;
        Some((x.checked_add(client.left - outer.left)?, y.checked_add(client.top - outer.top)?))
    }

    /// A point in the window's client coordinates moved into the bar's
    /// drawing coordinates: unchanged for SB_CTL, window-relative for the
    /// standard bars. # C: O(N_windows)
    pub fn scroll_point_from_client(&self, window: WindowId, bar: i32, pt: (i32, i32)) -> Option<(i32, i32)> {
        if bar == SB_CTL { return Some(pt); }
        let outer = self.rect(window)?;
        let client = self.client_rect_raw(window)?;
        Some((pt.0.checked_add(client.left - outer.left)?, pt.1.checked_add(client.top - outer.top)?))
    }

    /// Run one tracking event against the window's current bar. # C: O(N_windows)
    pub fn scroll_track_event(&mut self, window: WindowId, bar: i32, event: ScrollEvent, pt: (i32, i32), cx: i32, cy: i32, dpi: u32)
        -> Result<Vec<ScrollEffect>, ScrollError> {
        if bar != SB_CTL { self.allocate_standard_scroll(window)?; }
        let (geometry, state) = self.scroll_bar_geometry(window, bar, cx, cy, dpi)?;
        let style = self.get(window).ok_or(ScrollError::InvalidWindow)?.style;
        let painted = bar != SB_CTL && state.painted;
        let input = EventInput { bar, geometry, state, metric: cx, dpi, style,
            captured: self.capture == Some(window), focused: self.focus == Some(window), painted };
        Ok(self.scroll_track.event(window, event, pt, &input))
    }

    /// SIF_TRACKPOS reports the dragged value while this window is tracked.
    /// # C: O(1)
    pub(super) fn report_tracked_pos(&self, window: WindowId, info: &mut ScrollInfo) {
        if info.mask & SIF_TRACKPOS != 0 && info.cb_size == SCROLLINFO_BYTES as u32 && self.scroll_track.info.win == Some(window) {
            info.track_pos = self.scroll_track.info.thumb_val;
        }
    }
}
