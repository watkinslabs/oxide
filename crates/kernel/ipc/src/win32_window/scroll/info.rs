//! `SCROLLBARINFO`: one bar's screen rectangle, thumb extent and per-part
//! state, for standard bars and scrollbar controls alike.
use super::owner::{scrollbar_states, SCROLLBAR_STATE_PARTS};
use super::track::ScrollHit;
use super::{ScrollError, SB_CTL, SB_HORZ, SB_VERT};
use crate::win32_window::{WindowId, WindowManager, WindowRect};

const WS_HSCROLL: u32 = 0x0010_0000;
const WS_VSCROLL: u32 = 0x0020_0000;

/// `rect` is in screen coordinates; `thumb_size` is the record's
/// `dxyLineButton`, the thumb's extent along the bar.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ScrollBarInfo { pub rect: WindowRect, pub thumb_size: i32, pub thumb_top: i32, pub thumb_bottom: i32, pub states: [u32; SCROLLBAR_STATE_PARTS] }

impl WindowManager {
    /// The bar's drawing rectangle at its committed position, moved by the
    /// window rectangle's screen origin; the pressed part follows the process
    /// tracker while this window holds the capture. `cx`/`cy` are
    /// SM_CXVSCROLL/SM_CYHSCROLL. # C: O(N_windows * depth)
    pub fn scroll_bar_info(&self, window: WindowId, bar: i32, cx: i32, cy: i32, dpi: u32) -> Result<ScrollBarInfo, ScrollError> {
        let (geometry, state) = self.scroll_bar_geometry(window, bar, cx, cy, dpi)?;
        let record = self.get(window).ok_or(ScrollError::InvalidWindow)?;
        let outer = self.rect(window).ok_or(ScrollError::InvalidWindow)?;
        let client = self.client_rect_raw(window).ok_or(ScrollError::InvalidWindow)?;
        let (x, y) = self.client_screen_origin(window).map_err(|_| ScrollError::InvalidWindow)?;
        let (x, y) = (x - (client.left - outer.left), y - (client.top - outer.top));
        let r = geometry.rect;
        let rect = WindowRect { left: r.left + x, top: r.top + y, right: r.right + x, bottom: r.bottom + y };
        let styled = match bar { SB_HORZ => record.style & WS_HSCROLL != 0, SB_VERT => record.style & WS_VSCROLL != 0, _ => true };
        let tracker = self.scroll_tracker();
        let pressed = if (bar == SB_VERT) == tracker.info.vertical && self.capture_window() == Some(window) { tracker.info.hit } else { ScrollHit::Nowhere };
        let enabled = bar != SB_CTL || self.is_enabled(window);
        Ok(ScrollBarInfo { rect, thumb_size: geometry.thumb_size, thumb_top: geometry.thumb_pos,
            thumb_bottom: geometry.thumb_pos + geometry.thumb_size, states: scrollbar_states(state, bar, styled, enabled, pressed) })
    }
}

#[cfg(test)]
#[path = "tests/info.rs"]
mod tests;
