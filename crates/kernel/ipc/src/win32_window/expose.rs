//! Area revealed by a visibility, geometry or z-order change of one window.
//! Old visible area no longer covered is invalidated, erased, on the parent and
//! every child under it; area the window newly shows is invalidated on the
//! window itself. Top-level windows expose nothing on a parent: the native
//! compositor owns top-level stacking.
use super::*;
use super::paint_damage::{RDW_ALLCHILDREN, RDW_ERASE, RDW_INVALIDATE, FRAME_REDRAW};

/// Parent exposure: invalidate and erase, descending into every child.
const PARENT_EXPOSE: u32 = RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN;

/// Whole-window visible region captured before a change.
#[derive(Debug)]
pub(super) struct VisibleSnapshot {
    /// Screen coordinates.
    region: PaintRegion,
    /// Screen origin of the window rectangle when captured.
    window: (i32, i32),
}

impl WindowManager {
    /// Capture the whole-window visible region before a change. # C: O(windows² + regions²)
    pub(super) fn visible_snapshot(&self, id: WindowId) -> Result<VisibleSnapshot, WindowError> {
        let (region, window) = self.window_visible_screen(id)?;
        Ok(VisibleSnapshot { region, window })
    }

    /// Invalidate what the change since `old` revealed. `own` also invalidates
    /// area the window newly shows, compared in window-relative coordinates
    /// so a move alone reveals nothing on the window itself.
    /// # C: O(windows² + regions²); # Sleeps: no
    pub(super) fn expose_window(&mut self, id: WindowId, old: &VisibleSnapshot, own: bool) -> Result<(), WindowError> {
        let parent = self.get(id).ok_or(WindowError::NoSuchWindow)?.parent;
        let (new, window) = self.window_visible_screen(id)?;
        if own && !new.is_empty() {
            let mut shown = new.translated(neg(window.0)?, neg(window.1)?)?;
            shown.subtract(&old.region.translated(neg(old.window.0)?, neg(old.window.1)?)?)?;
            if !shown.is_empty() {
                let outer = self.rect(id).ok_or(WindowError::NoSuchWindow)?;
                let client = self.client_rect_raw(id).unwrap_or(outer);
                let dx = client.left.checked_sub(outer.left).ok_or(WindowError::InvalidParent)?;
                let dy = client.top.checked_sub(outer.top).ok_or(WindowError::InvalidParent)?;
                let local = shown.translated(neg(dx)?, neg(dy)?)?;
                self.redraw_tree(id, Some(&local), FRAME_REDRAW, |_, _, region| region.try_copy())?;
            }
        }
        let Some(parent) = parent else { return Ok(()); };
        if old.region.is_empty() { return Ok(()); }
        let mut revealed = old.region.try_copy()?;
        revealed.subtract(&new)?;
        if revealed.is_empty() { return Ok(()); }
        let origin = self.client_screen_origin(parent)?;
        let local = revealed.translated(neg(origin.0)?, neg(origin.1)?)?;
        self.redraw_tree(parent, Some(&local), PARENT_EXPOSE, |_, _, region| region.try_copy())
    }
}

fn neg(v: i32) -> Result<i32, WindowError> { v.checked_neg().ok_or(WindowError::InvalidParent) }

#[cfg(test)]
#[path = "tests/expose.rs"]
mod tests;
