//! Exposure of a top level and its native child windows as one surface.
//!
//! A child control draws into its top level's surface; its X window is only
//! where those pixels land. The display exposes a newly viewable top level as
//! a series of bands around its children, then each child separately, and a
//! child X window has no background of its own: until its exposure is
//! answered it shows the storage beneath it. Answering band by band and child
//! by child puts the window on screen in pieces, with every child still black.
//! The top level's series is therefore collected, and when it ends the held
//! surface is restored over the exposed bounds - the top level and every
//! visible descendant - in one batch. What the surface does not hold still
//! goes to the window to repaint.
use super::{requests, Backend, BackendError, BridgeEvent, Rect};
use crate::ffi;

/// The overlap of two rectangles, or `None`. # C: O(1)
pub(crate) fn overlap(a: Rect, b: Rect) -> Option<Rect> {
    let r = Rect { left: a.left.max(b.left), top: a.top.max(b.top), right: a.right.min(b.right), bottom: a.bottom.min(b.bottom) };
    (r.left < r.right && r.top < r.bottom).then_some(r)
}

/// The smallest rectangle holding both. # C: O(1)
pub(crate) fn bounds(a: Option<Rect>, b: Rect) -> Rect {
    a.map_or(b, |a| Rect { left: a.left.min(b.left), top: a.top.min(b.top), right: a.right.max(b.right), bottom: a.bottom.max(b.bottom) })
}

impl Backend {
    /// One exposure of `hwnd`; `last` when no more of its series follow.
    /// Returns damage the window itself must repaint. # C: O(subtree pixels) at a series end
    pub(super) fn expose(&mut self, hwnd: u32, rect: Rect, last: bool) -> Option<BridgeEvent> {
        let window = self.windows.get(&hwnd)?;
        let toplevel = window.parent == self.root;
        let empty = rect.right <= rect.left || rect.bottom <= rect.top;
        // Every exposure is answered from the surface wherever it holds the
        // pixels; only what it does not hold goes to the window to repaint.
        let surface = window.surface.as_ref().filter(|s| !empty && s.width == window.width && s.height == window.height && rect.is_inside(s.width, s.height));
        let held = surface.is_some_and(|s| s.holds(rect));
        let forward = (!empty && !held).then_some(BridgeEvent::Damage { hwnd, rect });
        if !toplevel {
            let Some(surface) = surface else { return forward; };
            let pieces: Vec<Rect> = surface.areas().iter().filter_map(|area| overlap(*area, rect)).collect();
            let mut cookies = Vec::new();
            let served = pieces.into_iter().try_for_each(|piece| self.submit_retained(hwnd, piece, ffi::CLIP_BY_CHILDREN, &mut cookies))
                .and_then(|()| requests::finish(self.conn, hwnd, cookies));
            return if served.is_ok() { forward } else { Some(BridgeEvent::Damage { hwnd, rect }) };
        }
        let serve = surface.is_some();
        let window = self.windows.get_mut(&hwnd)?;
        if serve { window.exposed = Some(bounds(window.exposed, rect)); }
        if last {
            if let Some(area) = self.windows.get_mut(&hwnd).and_then(|w| w.exposed.take()) {
                if self.replay_subtree(hwnd, area).is_err() { self.pending.push_back(BridgeEvent::Damage { hwnd, rect: area }); }
            }
        }
        forward
    }

    /// Restore `area` of a top level from retained surfaces: its own held
    /// pixels, then each visible descendant's within the same area, as one
    /// completed batch. # C: O(windows^2 + area pixels)
    pub(super) fn replay_subtree(&self, hwnd: u32, area: Rect) -> Result<(), BackendError> {
        let top = self.windows.get(&hwnd).ok_or(BackendError::InvalidCommand)?;
        let mut cookies = Vec::new();
        let mut targets = vec![(hwnd, area)];
        let mut pending = vec![(top.xid, 0i32, 0i32, area)];
        while let Some((parent, x, y, clip)) = pending.pop() {
            for (id, child) in self.windows.iter().filter(|(_, w)| w.parent == parent && w.requested_visible) {
                let left = x + child.rect.left; let top = y + child.rect.top;
                let placed = Rect { left, top, right: left + child.width as i32, bottom: top + child.height as i32 };
                let Some(cut) = overlap(clip, placed) else { continue; };
                targets.push((*id, Rect { left: cut.left - left, top: cut.top - top, right: cut.right - left, bottom: cut.bottom - top }));
                pending.push((child.xid, left, top, cut));
            }
        }
        for (id, local) in targets {
            let Some(surface) = self.windows.get(&id).and_then(|w| w.surface.as_ref()) else { continue; };
            let pieces: Vec<Rect> = surface.areas().iter().filter_map(|held| overlap(*held, local)).collect();
            for piece in pieces { self.submit_retained(id, piece, ffi::CLIP_BY_CHILDREN, &mut cookies)?; }
        }
        requests::finish(self.conn, hwnd, cookies)
    }
}
