//! Client surfaces (`31gb§2`): display windows another client created for a
//! window's Vulkan WSI. This backend is their one placer: it adopts each into
//! its window's XID over the client area the kernel names, keeps it above the
//! window's own pixels, and parks it unmapped at the root when its window goes,
//! so the creator's swapchain outlives the window as on a detached surface.
use super::{Backend, BackendError, Rect, Xid};
use crate::ffi;
use syscall::nt_compositor::client_surface::ClientSurface;

impl Backend {
    /// # C: O(log windows) plus one checked batch
    pub(super) fn client_surface(&mut self, hwnd: u32, surface: ClientSurface) -> Result<(), BackendError> {
        let parent = self.windows.get(&hwnd).ok_or(BackendError::InvalidCommand)?.xid;
        let xid = surface.xid();
        // A window this backend presents is never someone's client surface.
        if self.xid_to_hwnd.contains_key(&xid) || xid == self.root { return Err(BackendError::InvalidCommand); }
        match surface {
            ClientSurface::Place { rect, .. } => {
                let x = i16::try_from(rect.x).map_err(|_| BackendError::InvalidCommand)?;
                let y = i16::try_from(rect.y).map_err(|_| BackendError::InvalidCommand)?;
                let (width, height) = crate::extent::backing((rect.width, rect.height));
                let values = [x as i32 as u32, y as i32 as u32, width, height, ffi::STACK_ABOVE];
                let mask = ffi::CONFIGURE_X | ffi::CONFIGURE_Y | ffi::CONFIGURE_WIDTH | ffi::CONFIGURE_HEIGHT | ffi::CONFIGURE_STACK_MODE;
                let adopt = self.client_surfaces.get(&xid).map(|(owner, _)| *owner) != Some(hwnd);
                super::trace::request(hwnd, xid, "client-surface", format_args!("parent={parent:#x} rect={rect:?} adopt={adopt}"));
                let mut cookies = Vec::new();
                // SAFETY: live connection; the XIDs are server identities the
                // checked batch validates, refusing a vanished one.
                unsafe {
                    if adopt { cookies.push(ffi::xcb_reparent_window_checked(self.conn, xid, parent, x, y)); }
                    cookies.push(ffi::xcb_configure_window_checked(self.conn, xid, mask, values.as_ptr()));
                    if rect.width == 0 || rect.height == 0 { ffi::xcb_unmap_window(self.conn, xid); }
                    else { cookies.push(ffi::xcb_map_window_checked(self.conn, xid)); }
                }
                super::requests::finish(self.conn, hwnd, cookies)?;
                let covered = Rect { left: rect.x, top: rect.y, right: rect.x + rect.width as i32, bottom: rect.y + rect.height as i32 };
                self.client_surfaces.insert(xid, (hwnd, covered));
                // The surface's pixels are the window's: a top level waiting
                // for a complete picture may now have one.
                let map = self.windows.get(&hwnd).is_some_and(|w| w.requested_visible) && self.mappable(hwnd);
                if map { self.map_now(hwnd)?; }
                Ok(())
            }
            ClientSurface::Detach { .. } => {
                if self.client_surfaces.get(&xid).map(|(owner, _)| *owner) != Some(hwnd) { return Err(BackendError::InvalidCommand); }
                self.client_surfaces.remove(&xid);
                self.park(hwnd, xid);
                Ok(())
            }
        }
    }

    /// Move the client surfaces of windows about to be destroyed out of the
    /// subtree, unmapped at the root. # C: O(surfaces)
    pub(super) fn park_client_surfaces(&mut self, gone: &[u32]) {
        let parked: Vec<(Xid, u32)> = self.client_surfaces.iter().filter(|(_, (hwnd, _))| gone.contains(hwnd)).map(|(xid, (hwnd, _))| (*xid, *hwnd)).collect();
        for (xid, hwnd) in parked { self.client_surfaces.remove(&xid); self.park(hwnd, xid); }
    }

    /// Rectangles of `hwnd` its placed client surfaces cover: pixels the
    /// window owns without a frame of its own. # C: O(surfaces)
    pub(super) fn client_surface_cover(&self, hwnd: u32) -> impl Iterator<Item = Rect> + '_ {
        self.client_surfaces.values().filter(move |(owner, rect)| *owner == hwnd && rect.left < rect.right && rect.top < rect.bottom).map(|(_, rect)| *rect)
    }

    /// Unchecked: the creator may already have destroyed its window.
    fn park(&self, hwnd: u32, xid: Xid) {
        super::trace::request(hwnd, xid, "client-surface-park", format_args!(""));
        // SAFETY: live connection; a stale XID yields an ignored error event.
        unsafe { ffi::xcb_unmap_window(self.conn, xid); ffi::xcb_reparent_window(self.conn, xid, self.root, 0, 0); ffi::xcb_flush(self.conn); }
    }
}
