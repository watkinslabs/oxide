//! The icon property a window manager reads for a top level: `_NET_WM_ICON`,
//! CARDINAL format 32, each image its width, its height, then its ARGB
//! pixels rows top down. No images removes the property. The window's
//! constant opacity is `_NET_WM_WINDOW_OPACITY`, removed when opaque.
use super::Backend;
use crate::ffi;
use syscall::nt_compositor::icon::Image;

/// The property's cardinals for a set of images. # C: O(pixels)
pub(crate) fn cardinals(images: &[Image]) -> Vec<u32> {
    let mut out = Vec::with_capacity(images.iter().map(|image| 2 + image.argb.len()).sum());
    for image in images { out.push(image.width); out.push(image.height); out.extend_from_slice(&image.argb); }
    out
}

impl Backend {
    /// Replace or remove one window's `_NET_WM_WINDOW_OPACITY`, the constant
    /// alpha the compositing manager shows it with; opaque removes it.
    /// # C: O(1)
    pub(super) fn publish_opacity(&self, xid: ffi::Window, opacity: u32) {
        // SAFETY: publish_opacity passes the live backend connection, an XID it created and a value outliving the call.
        unsafe {
            if opacity == syscall::nt_compositor::OPAQUE { ffi::xcb_delete_property(self.conn, xid, self.atoms.net_wm_window_opacity); }
            else { ffi::xcb_change_property(self.conn, ffi::PROP_MODE_REPLACE, xid, self.atoms.net_wm_window_opacity, ffi::ATOM_CARDINAL, 32, 1, (&opacity as *const u32).cast()); }
            ffi::xcb_flush(self.conn);
        }
    }

    /// Replace or remove one window's icon property. # C: O(pixels)
    pub(super) fn publish_icon(&self, xid: ffi::Window, images: &[Image]) {
        let values = cardinals(images);
        // SAFETY: publish_icon passes the live backend connection, an XID it created and a buffer outliving the calls.
        unsafe {
            if values.is_empty() { ffi::xcb_delete_property(self.conn, xid, self.atoms.net_wm_icon); }
            else { ffi::xcb_change_property(self.conn, ffi::PROP_MODE_REPLACE, xid, self.atoms.net_wm_icon, ffi::ATOM_CARDINAL, 32, values.len() as u32, values.as_ptr() as *const _); }
            ffi::xcb_flush(self.conn);
        }
    }
}
