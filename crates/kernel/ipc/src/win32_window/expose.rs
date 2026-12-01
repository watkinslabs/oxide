//! Update-region consequences of one committed position change (`31fl§5`):
//! the single place a move, resize, show, hide or z-order change decides
//! what is dirty. Area the window no longer covers is invalidated, erased,
//! on the parent and every child under it; area the window newly shows, and
//! the whole window when its frame or client changed without valid bits, is
//! invalidated on the window and its children; a hidden window and its
//! children are validated; surviving coverage is cropped to the new extent.
//! Top-level windows expose nothing on a parent: the native compositor owns
//! top-level stacking.
use super::*;
use super::paint_damage::{RDW_ALLCHILDREN, RDW_ERASE, RDW_INVALIDATE, FRAME_REDRAW};

/// Parent exposure: invalidate and erase, descending into every child.
const PARENT_EXPOSE: u32 = RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN;
const SWP_NOREDRAW: u32 = 0x0008;
const SWP_FRAMECHANGED: u32 = 0x0020;
const SWP_SHOWWINDOW: u32 = 0x0040;
const SWP_HIDEWINDOW: u32 = 0x0080;
const SWP_NOCOPYBITS: u32 = 0x0100;

/// Whole-window visible region captured before a change.
#[derive(Debug)]
pub(super) struct VisibleSnapshot {
    /// Screen coordinates.
    region: PaintRegion,
    /// Screen origin of the window rectangle when captured.
    window: (i32, i32),
}

/// State a position change is compared against; absent when the window is
/// neither visible nor being shown under visible ancestors.
#[derive(Debug)]
pub(super) struct PositionSnapshot { vis: VisibleSnapshot, window: WindowRect, client: WindowRect }

impl WindowManager {
    /// Capture the whole-window visible region before a change. # C: O(windows² + regions²)
    pub(super) fn visible_snapshot(&self, id: WindowId) -> Result<VisibleSnapshot, WindowError> {
        let (region, window) = self.window_visible_screen(id)?;
        Ok(VisibleSnapshot { region, window })
    }

    /// Capture before a position commit. `show` is the request's show bit.
    /// # C: O(windows² + regions²)
    pub(super) fn position_snapshot(&self, id: WindowId, show: bool) -> Result<Option<PositionSnapshot>, WindowError> {
        let record = self.get(id).ok_or(WindowError::NoSuchWindow)?;
        if !(record.is_visible() || show) { return Ok(None); }
        if let Some(parent) = record.parent { if !self.drawable(parent) { return Ok(None); } }
        let window = self.rect(id).ok_or(WindowError::NoSuchWindow)?;
        let client = record.client_rect.unwrap_or(window);
        Ok(Some(PositionSnapshot { vis: self.visible_snapshot(id)?, window, client }))
    }

    /// Update-region work after new rectangles, visibility and z-order are
    /// committed. `valid` is the destination rectangle whose bits the caller
    /// preserves, in parent client coordinates; absent means none.
    /// # C: O(windows² + regions²); # Sleeps: no
    pub(super) fn position_redraw(&mut self, id: WindowId, old: Option<PositionSnapshot>, flags: u32,
        valid: Option<WindowRect>) -> Result<(), WindowError> {
        let Some(old) = old else { return Ok(()); };
        let mut exposed = if flags & SWP_NOREDRAW == 0 { self.expose_window(id, &old.vis)? } else { None };
        let record = self.get(id).ok_or(WindowError::NoSuchWindow)?;
        if !record.is_visible() {
            self.validate_whole_window(id);
            return self.validate_children(id);
        }
        self.crop_update_regions(id)?;
        if flags & SWP_NOREDRAW != 0 { return Ok(()); }
        let window = self.rect(id).ok_or(WindowError::NoSuchWindow)?;
        let client = record.client_rect.unwrap_or(window);
        if position_changed(&old, window, client, valid, flags) {
            let mut whole = PaintRegion::from_rect(window)?;
            if let Some(valid) = valid.filter(|r| r.left < r.right && r.top < r.bottom) {
                // Pending coverage inside the valid rectangle is not copied as
                // valid pixels: it stays invalid at its new place.
                let mut kept = PaintRegion::from_rect(valid)?.translated(neg(client.left)?, neg(client.top)?)?;
                if let Some((_, damage)) = self.dirty.iter().find(|(window, _)| *window == id) { kept.subtract(&damage.region)?; }
                whole.subtract(&kept.translated(client.left, client.top)?)?;
            }
            let whole = whole.translated(neg(client.left)?, neg(client.top)?)?;
            match exposed.as_mut() { Some(region) => region.union(&whole)?, None => exposed = Some(whole) }
        }
        match exposed {
            Some(region) if !region.is_empty() => self.redraw_tree(id, Some(&region), FRAME_REDRAW, |_, _, region| region.try_copy()),
            _ => Ok(()),
        }
    }

    /// Invalidate on the parent what the change since `old` revealed and
    /// answer the area the window newly shows, in its client coordinates,
    /// compared window-relative so a move alone reveals nothing on it.
    /// # C: O(windows² + regions²); # Sleeps: no
    pub(super) fn expose_window(&mut self, id: WindowId, old: &VisibleSnapshot) -> Result<Option<PaintRegion>, WindowError> {
        let record = self.get(id).ok_or(WindowError::NoSuchWindow)?;
        let parent = record.parent;
        let (new, window) = self.window_visible_screen(id)?;
        let mut shown = None;
        if !new.is_empty() {
            let mut own = new.translated(neg(window.0)?, neg(window.1)?)?;
            own.subtract(&old.region.translated(neg(old.window.0)?, neg(old.window.1)?)?)?;
            if !own.is_empty() {
                let outer = self.rect(id).ok_or(WindowError::NoSuchWindow)?;
                let client = self.client_rect_raw(id).unwrap_or(outer);
                let dx = client.left.checked_sub(outer.left).ok_or(WindowError::InvalidParent)?;
                let dy = client.top.checked_sub(outer.top).ok_or(WindowError::InvalidParent)?;
                shown = Some(own.translated(neg(dx)?, neg(dy)?)?);
            }
        }
        let Some(parent) = parent else { return Ok(shown); };
        if old.region.is_empty() { return Ok(shown); }
        let mut revealed = old.region.try_copy()?;
        revealed.subtract(&new)?;
        if revealed.is_empty() { return Ok(shown); }
        let origin = self.client_screen_origin(parent)?;
        let local = revealed.translated(neg(origin.0)?, neg(origin.1)?)?;
        self.redraw_tree(parent, Some(&local), PARENT_EXPOSE, |_, _, region| region.try_copy())?;
        Ok(shown)
    }

    /// Exposure of a window leaving the screen: only its parent repaints.
    /// # C: as `expose_window`
    pub(super) fn expose_removed(&mut self, id: WindowId, old: &VisibleSnapshot) -> Result<(), WindowError> {
        self.expose_window(id, old).map(|_| ())
    }

    /// Replace one window's pending state, keeping the thread's paint
    /// readiness in step. # C: O(N_dirty + N_queues)
    fn set_damage(&mut self, id: WindowId, damage: PaintDamage) {
        let before = self.paint_obligations(id);
        let index = self.dirty.iter().position(|(window, _)| *window == id);
        match index {
            Some(index) if damage.pending() => self.dirty[index].1 = damage,
            Some(index) => { self.dirty.remove(index); }
            None if damage.pending() => { if self.dirty.try_reserve(1).is_ok() { self.dirty.push((id, damage)); } }
            None => {}
        }
        self.note_paint_change(id, before);
    }

    /// No further paint for the window: region, erase, frame and internal
    /// paint all go. # C: O(N_dirty + N_queues)
    fn validate_whole_window(&mut self, id: WindowId) { self.set_damage(id, PaintDamage::default()); }

    /// Validate every visible descendant. # C: O(N_windows² + N_dirty)
    fn validate_children(&mut self, id: WindowId) -> Result<(), WindowError> {
        let mut stack = Vec::new(); stack.try_reserve(1).map_err(|_| WindowError::NoMemory)?; stack.push(id);
        let mut visited = 0usize;
        while let Some(parent) = stack.pop() {
            visited += 1; if visited > self.windows.len() { return Err(WindowError::InvalidParent); }
            let children: Vec<WindowId> = self.windows.iter()
                .filter(|(_, r)| r.parent == Some(parent) && r.is_visible()).map(|(child, _)| *child).collect();
            for child in children {
                self.validate_whole_window(child);
                stack.try_reserve(1).map_err(|_| WindowError::NoMemory)?; stack.push(child);
            }
        }
        Ok(())
    }

    /// Crop the window's update region to its visible window rectangle and
    /// every descendant's to the window's visible client rectangle.
    /// # C: O(N_windows² + regions)
    fn crop_update_regions(&mut self, id: WindowId) -> Result<(), WindowError> {
        self.crop_one(id, self.visible_paint_rect(id, true))?;
        let mut stack = Vec::new(); stack.try_reserve(1).map_err(|_| WindowError::NoMemory)?;
        stack.push((id, self.visible_paint_rect(id, false)));
        let mut visited = 0usize;
        while let Some((parent, rect)) = stack.pop() {
            visited += 1; if visited > self.windows.len() { return Err(WindowError::InvalidParent); }
            let children: Vec<WindowId> = self.windows.iter()
                .filter(|(_, r)| r.parent == Some(parent) && r.is_visible()).map(|(child, _)| *child).collect();
            for child in children {
                let frame = self.rect(child).ok_or(WindowError::NoSuchWindow)?;
                let client = self.client_rect_raw(child).unwrap_or(frame);
                let inside = rect.is_some_and(|r| frame.left >= r.left && frame.top >= r.top && frame.right <= r.right && frame.bottom <= r.bottom);
                if inside { continue; }
                let local = match rect { Some(r) => offset(r, neg(client.left)?, neg(client.top)?), None => None };
                if rect.is_some() && local.is_none() { return Err(WindowError::InvalidParent); }
                self.crop_one(child, local)?;
                stack.try_reserve(1).map_err(|_| WindowError::NoMemory)?; stack.push((child, local));
            }
        }
        Ok(())
    }

    /// Crop one window's update region to `rect` in its client coordinates;
    /// absent clears it. Internal paint survives. # C: O(N_dirty + region)
    fn crop_one(&mut self, id: WindowId, rect: Option<WindowRect>) -> Result<(), WindowError> {
        let Some((_, damage)) = self.dirty.iter().find(|(window, _)| *window == id) else { return Ok(()); };
        if damage.region.is_empty() { return Ok(()); }
        let mut next = damage.try_copy()?;
        next.region = match rect { Some(rect) => next.region.clipped(rect)?, None => PaintRegion::default() };
        if next.region.is_empty() { next.erase = false; next.delayed_erase = false; next.nonclient = false; }
        self.set_damage(id, next); Ok(())
    }
}

/// Whether the frame or client changed in a way the preserved bits do not
/// cover. Without copied bits any change of either rectangle counts; with
/// them only a change that does not follow the window's own offset, or a
/// valid rectangle short of the whole client. # C: O(1)
fn position_changed(old: &PositionSnapshot, window: WindowRect, client: WindowRect, valid: Option<WindowRect>, flags: u32) -> bool {
    if flags & SWP_NOCOPYBITS != 0 {
        return flags & SWP_FRAMECHANGED != 0 || window != old.window || client != old.client;
    }
    let dx = i64::from(window.left) - i64::from(old.window.left);
    let dy = i64::from(window.top) - i64::from(old.window.top);
    let follows = |new: WindowRect, was: WindowRect| i64::from(new.left) - i64::from(was.left) == dx
        && i64::from(new.right) - i64::from(was.right) == dx && i64::from(new.top) - i64::from(was.top) == dy
        && i64::from(new.bottom) - i64::from(was.bottom) == dy;
    flags & SWP_FRAMECHANGED != 0 || !follows(window, old.window) || !follows(client, old.client) || valid != Some(client)
}

/// The valid rectangle the reference derives when the window procedure
/// names none: the new client rectangle cut to the extent both clients
/// share, anchored top-left, and none for a show, hide, redraw-less or
/// copy-less request. # C: O(1)
pub(super) fn default_valid(old_client: WindowRect, client: WindowRect, flags: u32) -> Option<WindowRect> {
    if flags & (SWP_NOREDRAW | SWP_SHOWWINDOW | SWP_HIDEWINDOW | SWP_NOCOPYBITS) != 0 { return None; }
    let width = (client.right.checked_sub(client.left)?).min(old_client.right.checked_sub(old_client.left)?);
    let height = (client.bottom.checked_sub(client.top)?).min(old_client.bottom.checked_sub(old_client.top)?);
    if width <= 0 || height <= 0 { return None; }
    Some(WindowRect { left: client.left, top: client.top, right: client.left.checked_add(width)?, bottom: client.top.checked_add(height)? })
}

fn offset(r: WindowRect, dx: i32, dy: i32) -> Option<WindowRect> {
    Some(WindowRect { left: r.left.checked_add(dx)?, top: r.top.checked_add(dy)?, right: r.right.checked_add(dx)?, bottom: r.bottom.checked_add(dy)? })
}

fn neg(v: i32) -> Result<i32, WindowError> { v.checked_neg().ok_or(WindowError::InvalidParent) }

#[cfg(test)]
#[path = "tests/expose.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/redraw_owner.rs"]
mod redraw_owner_tests;
