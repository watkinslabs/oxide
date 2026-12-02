//! A managed top level's first pixels on screen are its own.
//!
//! The display fills a window with its background the moment the window is
//! mapped. A managed top level is mapped by the window manager, later and on
//! its own schedule, so an image sent right after the map request lands on an
//! unmapped window and is discarded: the window shows its black background,
//! and its child windows (which have no background of their own) whatever lay
//! beneath, until the backend answers the exposure. Before such a window's
//! map is requested, its background and each visible descendant's therefore
//! become a copy of that window's retained surface, so the display's own
//! map-time fill is the window's last frame. A descendant with nothing
//! retained shows its parent's background through its own. The plain
//! backgrounds return once the map has happened. Storage a surface never
//! received is the same black the plain background is.
//!
//! An override-redirect window is mapped by its own request, so the image
//! that follows the request in the same stream lands on it; it needs none of
//! this.
use super::{requests, Backend, BackendError, Rect, Xid};
use crate::ffi;

/// The background pixel a top level has outside a map in flight: black,
/// the display's fill for what the window has not drawn.
pub(super) const PLAIN_BACKGROUND: u32 = 0;
/// A child window's background outside a map in flight: none, so it shows
/// what its parent's drawing left beneath it.
const BACKGROUND_NONE: u32 = 0;
/// Background attribute value: tile the parent's background.
const BACKGROUND_PARENT_RELATIVE: u32 = 1;

impl Backend {
    /// Visible descendants of `xid`, parents before children. # C: O(windows^2)
    fn shown_descendants(&self, xid: Xid) -> Vec<u32> {
        let mut found = Vec::new();
        let mut pending = vec![xid];
        while let Some(parent) = pending.pop() {
            for (id, child) in self.windows.iter().filter(|(_, w)| w.parent == parent && w.requested_visible) {
                found.push(*id); pending.push(child.xid);
            }
        }
        found
    }

    /// Make a managed top level's background, and its visible descendants',
    /// their retained surfaces ahead of a map request. Nothing to do for an
    /// override-redirect window, a child, or one already prepared.
    /// # C: O(subtree pixels + windows^2)
    pub(super) fn map_paint(&mut self, hwnd: u32) -> Result<(), BackendError> {
        let window = self.windows.get(&hwnd).ok_or(BackendError::InvalidCommand)?;
        if window.parent != self.root || !window.managed || window.map_background { return Ok(()); }
        let mut cookies = Vec::new();
        let mut targets = vec![hwnd];
        targets.extend(self.shown_descendants(window.xid));
        let mut result = Ok(());
        for id in targets { result = result.and_then(|()| self.surface_background(id, &mut cookies)); }
        result.and_then(|()| requests::finish(self.conn, hwnd, cookies))?;
        if let Some(window) = self.windows.get_mut(&hwnd) { window.map_background = true; }
        Ok(())
    }

    /// One window's background becomes a copy of its surface, or its
    /// parent's background where it has no surface at its extent.
    /// # C: O(width * height)
    fn surface_background(&self, hwnd: u32, cookies: &mut Vec<ffi::VoidCookie>) -> Result<(), BackendError> {
        let window = self.windows.get(&hwnd).ok_or(BackendError::InvalidCommand)?;
        let Some(surface) = window.surface.as_ref().filter(|s| (s.width, s.height) == (window.width, window.height)) else {
            if window.parent != self.root {
                // SAFETY: surface_background names a live child window this backend created on the live connection.
                unsafe { ffi::xcb_change_window_attributes(self.conn, window.xid, ffi::CW_BACK_PIXMAP, &BACKGROUND_PARENT_RELATIVE); }
            }
            return Ok(());
        };
        let (width, height) = (u16::try_from(surface.width).map_err(|_| BackendError::InvalidCommand)?, u16::try_from(surface.height).map_err(|_| BackendError::InvalidCommand)?);
        // SAFETY: surface_background passes the live backend connection; the id is fresh.
        let pixmap = unsafe { ffi::xcb_generate_id(self.conn) };
        // SAFETY: the pixmap is created on the live connection against a window this backend owns, at that window's depth.
        cookies.push(unsafe { ffi::xcb_create_pixmap_checked(self.conn, self.depth, pixmap, window.xid, width, height) });
        let whole = Rect { left: 0, top: 0, right: surface.width as i32, bottom: surface.height as i32 };
        let written = self.put_surface(window, surface, pixmap, whole, cookies);
        // A window keeps its background pixmap after the pixmap id is freed.
        // SAFETY: surface_background names the live window and the pixmap it just created on the live connection.
        unsafe { ffi::xcb_change_window_attributes(self.conn, window.xid, ffi::CW_BACK_PIXMAP, &pixmap); ffi::xcb_free_pixmap(self.conn, pixmap); }
        written
    }

    /// The map has happened: every background in the window's subtree is
    /// plain again, which releases the copies. # C: O(windows^2)
    pub(super) fn release_map_paint(&mut self, hwnd: u32) {
        let Some(window) = self.windows.get_mut(&hwnd) else { return; };
        if !std::mem::take(&mut window.map_background) { return; }
        let xid = window.xid;
        // SAFETY: release_map_paint names live windows this backend created on the live connection.
        unsafe {
            ffi::xcb_change_window_attributes(self.conn, xid, ffi::CW_BACK_PIXEL, &PLAIN_BACKGROUND);
            for id in self.shown_descendants(xid) { if let Some(child) = self.windows.get(&id) { ffi::xcb_change_window_attributes(self.conn, child.xid, ffi::CW_BACK_PIXMAP, &BACKGROUND_NONE); } }
            ffi::xcb_flush(self.conn);
        }
    }
}
