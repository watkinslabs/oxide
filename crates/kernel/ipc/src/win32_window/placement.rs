//! Per-window placement record (normal rectangle, minimized and maximized
//! points, restore-to-maximized), the owned-popup re-show mark, and the
//! window a hide hands activation to.
use super::*;
use super::styles::{WS_CHILD, WS_DISABLED, WS_MAXIMIZE, WS_MINIMIZE, WS_POPUP, WS_VISIBLE, GW_HWNDNEXT, GW_OWNER};

/// A point no placement names.
pub const NO_POINT: (i32, i32) = (-1, -1);

/// Placement state the window record keeps. Points are in parent
/// coordinates; `NO_POINT` names none.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindowPlacement { pub normal: WindowRect, pub min_pos: (i32, i32), pub max_pos: (i32, i32), pub restore_max: bool }

impl WindowPlacement {
    /// A window's placement before creation records its rectangle. # C: O(1)
    pub const fn new() -> Self {
        Self { normal: WindowRect { left: 0, top: 0, right: 0, bottom: 0 }, min_pos: NO_POINT, max_pos: NO_POINT, restore_max: false }
    }
}

impl Default for WindowPlacement { fn default() -> Self { Self::new() } }

impl WindowManager {
    fn record_mut(&mut self, id: WindowId) -> Result<&mut WindowRecord, WindowError> {
        self.windows.iter_mut().find(|(window, _)| *window == id).map(|(_, record)| &mut **record).ok_or(WindowError::NoSuchWindow)
    }

    /// The stored placement, unrefreshed. # C: O(N_windows)
    pub fn placement(&self, id: WindowId) -> Option<WindowPlacement> { Some(self.get(id)?.placement) }

    /// Replace the stored placement. # C: O(N_windows)
    pub fn set_placement(&mut self, id: WindowId, placement: WindowPlacement) -> Result<(), WindowError> {
        self.record_mut(id)?.placement = placement; Ok(())
    }

    /// Set or clear restore-to-maximized. # C: O(N_windows)
    pub fn set_restore_max(&mut self, id: WindowId, on: bool) -> Result<(), WindowError> {
        self.record_mut(id)?.placement.restore_max = on; Ok(())
    }

    /// Record the current rectangle as the minimized point, the maximized
    /// point or the normal rectangle, as the style says the window is, then
    /// forget a maximized point the window no longer needs. `work` is the
    /// work area of the window's monitor. # C: O(N_windows)
    pub fn refresh_placement(&mut self, id: WindowId, work: WindowRect) -> Result<WindowPlacement, WindowError> {
        let rect = self.rect(id).ok_or(WindowError::NoSuchWindow)?;
        let record = self.record_mut(id)?;
        if record.style & WS_MINIMIZE != 0 { record.placement.min_pos = (rect.left, rect.top); }
        else if record.style & WS_MAXIMIZE != 0 { record.placement.max_pos = (rect.left, rect.top); }
        else { record.placement.normal = rect; }
        self.forget_max_pos(id, work)?;
        Ok(self.get(id).ok_or(WindowError::NoSuchWindow)?.placement)
    }

    /// A top-level window forgets its maximized point unless it is maximized
    /// short of covering `work` (a minimized one tests against an empty
    /// rectangle at the origin). A child keeps it. # C: O(N_windows)
    pub fn forget_max_pos(&mut self, id: WindowId, work: WindowRect) -> Result<(), WindowError> {
        let rect = self.rect(id).ok_or(WindowError::NoSuchWindow)?;
        let record = self.record_mut(id)?;
        if record.parent.is_some() { return Ok(()); }
        if record.style & WS_MAXIMIZE != 0 {
            let work = if record.style & WS_MINIMIZE == 0 { work } else { WindowRect { left: 0, top: 0, right: 0, bottom: 0 } };
            let covers = rect.left <= work.left && rect.top <= work.top && rect.right >= work.right && rect.bottom >= work.bottom;
            if covers { record.placement.max_pos = NO_POINT; }
        } else { record.placement.max_pos = NO_POINT; }
        Ok(())
    }

    /// Set or clear the owned-popup re-show mark. # C: O(N_windows)
    pub fn set_needs_show_owned_popup(&mut self, id: WindowId, on: bool) -> Result<(), WindowError> {
        self.record_mut(id)?.needs_show_owned_popup = on; Ok(())
    }

    /// Visible, enabled, not minimized, and not a plain child. # C: O(N_windows)
    pub fn can_activate(&self, id: WindowId) -> bool {
        let Some(record) = self.get(id) else { return false; };
        let style = record.style;
        style & WS_VISIBLE != 0 && style & (WS_POPUP | WS_CHILD) != WS_CHILD && style & (WS_MINIMIZE | WS_DISABLED) == 0
    }

    /// The window activation passes to when `id` stops being active: a popup's
    /// owner's root, else the next activatable window below it, else the
    /// first activatable one from the top down to it. # C: O(N_windows²)
    pub fn activation_successor(&self, id: WindowId) -> Option<WindowId> {
        let record = self.get(id)?;
        if record.style & WS_POPUP != 0 {
            if let Some(root) = self.window_relative(id, GW_OWNER).and_then(|owner| self.ancestor(owner, GA_ROOT)) {
                if self.can_activate(root) { return Some(root); }
            }
        }
        let mut cursor = id;
        while let Some(next) = self.window_relative(cursor, GW_HWNDNEXT) {
            if self.can_activate(next) { return Some(next); }
            cursor = next;
        }
        self.siblings_top_first(None).into_iter().take_while(|candidate| *candidate != id).find(|candidate| self.can_activate(*candidate))
    }
}

#[cfg(test)]
#[path = "tests/placement.rs"]
mod tests;
