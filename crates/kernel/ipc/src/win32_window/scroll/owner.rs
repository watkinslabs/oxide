//! OwnedWindow scrollbar accessors. The parent adds
//! `scroll: [ScrollState; 2]` to `OwnedWindow`; these helpers keep all state
//! attached to that lifetime.

use super::track::ScrollHit;
use super::super::{OwnedWindow, ScrollError, ScrollInfo, ScrollOutcome, ScrollState, WindowId, WindowManager, WindowError, SB_CTL, SB_HORZ, SB_VERT};

const WS_HSCROLL: u32 = 0x0010_0000;
const WS_VSCROLL: u32 = 0x0020_0000;

fn index(bar: i32) -> Option<usize> {
    match bar { SB_HORZ => Some(0), SB_VERT => Some(1), _ => None }
}

fn style_bit(bar: i32) -> Option<u32> {
    match bar { SB_HORZ => Some(WS_HSCROLL), SB_VERT => Some(WS_VSCROLL), _ => None }
}

impl OwnedWindow {
    /// Whether the HWND style shows this standard bar. The style is the only
    /// authority; `ScrollState::visible` is filled from it on every read and
    /// before every SetScrollInfo, never kept beside it. # C: O(1)
    fn styled(&self, bar: i32) -> bool {
        style_bit(bar).is_some_and(|bit| self.record.style & bit != 0)
    }

    pub fn get_scroll_info(&self, bar: i32, info: &mut ScrollInfo) -> Result<bool, ScrollError> {
        let Some(index) = index(bar) else { return Err(ScrollError::InvalidBar); };
        self.scroll[index].fill(info)
    }

    /// The returned action's show/hide is the style change the caller then
    /// applies through `set_scrollbar_style`. # C: O(1)
    pub fn set_scroll_info(&mut self, bar: i32, info: ScrollInfo, redraw: bool) -> Result<ScrollOutcome, ScrollError> {
        let Some(index) = index(bar) else { return Err(ScrollError::InvalidBar); };
        self.scroll_allocated = true;
        self.scroll[index].visible = self.styled(bar);
        self.scroll[index].apply_for_bar(bar, info, redraw)
    }

    pub fn scroll_state(&self, bar: i32) -> Result<ScrollState, ScrollError> {
        let Some(index) = index(bar) else { return Err(ScrollError::InvalidBar); };
        Ok(ScrollState { visible: self.styled(bar), ..self.scroll[index] })
    }
}

impl WindowManager {
    pub fn set_scrollbar_style(&mut self, window: WindowId, bar: i32, visible: bool) -> Result<u32, WindowError> {
        let bit = match bar { SB_HORZ => WS_HSCROLL, SB_VERT => WS_VSCROLL, _ => return Err(WindowError::InvalidParent) };
        let (style, ex_style) = self.window_styles(window).ok_or(WindowError::NoSuchWindow)?;
        let next = if visible { style | bit } else { style & !bit };
        self.set_window_styles(window, next, ex_style).map(|(previous, _)| previous)
    }

    /// Allocate both standard bars' state at its defaults if absent: the
    /// first set, enable, draw, track or bar-info query does. # C: O(N_windows)
    pub fn allocate_standard_scroll(&mut self, window: WindowId) -> Result<(), ScrollError> {
        let Some((_, owned)) = self.windows.iter_mut().find(|(candidate, _)| *candidate == window) else {
            return Err(ScrollError::InvalidWindow);
        };
        owned.scroll_allocated = true;
        Ok(())
    }

    /// The state a draw of a standard bar paints; drawing allocates it, as
    /// the first set, enable, track or bar-info query does. # C: O(N_windows)
    pub fn draw_scroll_state(&mut self, window: WindowId, bar: i32) -> Result<ScrollState, ScrollError> {
        if bar != SB_CTL { self.allocate_standard_scroll(window)?; }
        self.owned_scroll_state(window, bar)
    }

    pub fn owned_scroll_state(&self, window: WindowId, bar: i32) -> Result<ScrollState, ScrollError> {
        if bar == SB_CTL { return self.scroll_control_state(window); }
        let Some((_, owned)) = self.windows.iter().find(|(candidate, _)| *candidate == window) else {
            return Err(ScrollError::InvalidWindow);
        };
        owned.scroll_state(bar)
    }

    pub fn get_owned_scroll_info(&self, window: WindowId, bar: i32, info: &mut ScrollInfo) -> Result<bool, ScrollError> {
        let answer = self.get_owned_scroll_info_untracked(window, bar, info)?;
        self.report_tracked_pos(window, info);
        Ok(answer)
    }

    fn get_owned_scroll_info_untracked(&self, window: WindowId, bar: i32, info: &mut ScrollInfo) -> Result<bool, ScrollError> {
        if bar == SB_CTL { return self.scroll_control_state(window)?.fill(info); }
        let Some((_, owned)) = self.windows.iter().find(|(candidate, _)| *candidate == window) else {
            return Err(ScrollError::InvalidWindow);
        };
        // A window's standard bars answer once their state exists, whatever
        // the style says: a hidden bar keeps its range. Before the first
        // set, enable, draw, track or bar-info query there is nothing to read.
        if !owned.scroll_allocated { return Ok(false); }
        owned.get_scroll_info(bar, info)
    }

    pub fn set_owned_scroll_info(&mut self, window: WindowId, bar: i32, info: ScrollInfo, redraw: bool) -> Result<ScrollOutcome, ScrollError> {
        let Some((_, owned)) = self.windows.iter_mut().find(|(candidate, _)| *candidate == window) else {
            return Err(ScrollError::InvalidWindow);
        };
        owned.set_scroll_info(bar, info, redraw)
    }
}

/// `SCROLLBARINFO.rgstate` element count: the bar, then its five parts.
pub const SCROLLBAR_STATE_PARTS: usize = 6;
/// `SCROLLBARINFO` size in bytes: cbSize, rcScrollBar, three metrics plus one
/// reserved word, then six per-part states.
pub const SCROLLBARINFO_BYTES: usize = 4 + 16 + 16 + SCROLLBAR_STATE_PARTS * 4;
pub const STATE_SYSTEM_INVISIBLE: u32 = 0x0000_8000;
pub const STATE_SYSTEM_OFFSCREEN: u32 = 0x0001_0000;
pub const STATE_SYSTEM_UNAVAILABLE: u32 = 0x0000_0001;
pub const STATE_SYSTEM_PRESSED: u32 = 0x0000_0008;

/// Per-part accessibility state a scrollbar reports. `bar` is the whole bar;
/// the remaining entries are the top arrow, the page-up region, the thumb,
/// the page-down region and the bottom arrow, in that order. `pressed` is the
/// tracked part when this bar's orientation is tracked under capture.
/// # C: O(1)
pub fn scrollbar_states(state: ScrollState, bar: i32, styled_visible: bool, control_enabled: bool, pressed: ScrollHit)
    -> [u32; SCROLLBAR_STATE_PARTS] {
    let mut parts = [0u32; SCROLLBAR_STATE_PARTS];
    let part = match pressed {
        ScrollHit::Nowhere => None, ScrollHit::TopArrow => Some(1), ScrollHit::TopRect => Some(2),
        ScrollHit::Thumb => Some(3), ScrollHit::BottomRect => Some(4), ScrollHit::BottomArrow => Some(5),
    };
    if let Some(part) = part { parts[part] |= STATE_SYSTEM_PRESSED; }
    if bar != super::super::SB_CTL && !styled_visible { parts[0] |= STATE_SYSTEM_INVISIBLE; }
    if state.min >= state.max - (state.page - 1).max(0) {
        parts[0] |= if parts[0] & STATE_SYSTEM_INVISIBLE == 0 { STATE_SYSTEM_UNAVAILABLE } else { STATE_SYSTEM_OFFSCREEN };
    }
    if bar == super::super::SB_CTL && !control_enabled { parts[0] |= STATE_SYSTEM_UNAVAILABLE; }
    if state.flags & super::super::ESB_DISABLE_LTUP != 0 { parts[1] |= STATE_SYSTEM_UNAVAILABLE; }
    if state.pos == state.min { parts[2] |= STATE_SYSTEM_INVISIBLE; }
    if state.pos >= state.max - 1 { parts[4] |= STATE_SYSTEM_INVISIBLE; }
    if state.flags & super::super::ESB_DISABLE_RTDN != 0 { parts[5] |= STATE_SYSTEM_UNAVAILABLE; }
    parts
}

impl WindowManager {
    /// Record whether the nonclient paint drew a standard bar inside the
    /// clip; a scrollbar control has no such record. # C: O(N_windows)
    pub fn set_standard_scroll_painted(&mut self, window: WindowId, bar: i32, painted: bool) {
        let Some(index) = index(bar) else { return; };
        if let Some((_, owned)) = self.windows.iter_mut().find(|(candidate, _)| *candidate == window) {
            owned.scroll[index].painted = painted;
        }
    }

    /// A `WM_NCPAINT` about to be sent leaves each styled bar not yet painted.
    /// # C: O(N_windows)
    pub fn clear_standard_scroll_painted(&mut self, window: WindowId) {
        let Some(style) = self.get(window).map(|record| record.style) else { return; };
        for bar in [SB_HORZ, SB_VERT] {
            if style_bit(bar).is_some_and(|bit| style & bit != 0) { self.set_standard_scroll_painted(window, bar, false); }
        }
    }

    /// Store one bar's arrow-disable flags and report whether they changed.
    /// # C: O(N_windows)
    pub fn set_scroll_flags(&mut self, window: WindowId, bar: i32, flags: u32) -> Result<bool, ScrollError> {
        if bar == SB_CTL { return self.set_scroll_control_flags(window, flags); }
        let Some(index) = index(bar) else { return Err(ScrollError::InvalidBar); };
        let Some((_, owned)) = self.windows.iter_mut().find(|(candidate, _)| *candidate == window) else {
            return Err(ScrollError::InvalidWindow);
        };
        let changed = owned.scroll[index].flags != flags;
        owned.scroll_allocated = true;
        owned.scroll[index].flags = flags;
        Ok(changed)
    }
}

#[cfg(test)]
#[path = "tests/states.rs"]
mod state_tests;
