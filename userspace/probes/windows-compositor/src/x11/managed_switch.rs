//! A top level created unmanaged (override-redirect) becomes managed when it
//! is activated or made fullscreen, as the reference X11 driver decides at
//! every position change (`Managed::is_managed`): the window manager then
//! maps it, focuses it and routes the keyboard to it. A window never goes
//! back to unmanaged. A mapped window is withdrawn first, because a window
//! manager only takes a window over when it is mapped.
use super::{Backend, BackendError};
use crate::ffi;

impl Backend {
    /// Hand `hwnd` to the window manager when it is an unmanaged top level.
    /// Answers whether it was mapped and so must be mapped again
    /// ([`Self::remap_managed`]) once its manager state is set.
    /// # C: O(1) requests
    pub(super) fn make_managed(&mut self, hwnd: u32) -> Result<bool, BackendError> {
        let root = self.root;
        let window = self.windows.get_mut(&hwnd).ok_or(BackendError::InvalidCommand)?;
        if window.managed || window.parent != root { return Ok(false); }
        window.managed = true;
        let (xid, mapped) = (window.xid, window.viewable);
        window.viewable = false;
        let attributes = [0u32];
        // SAFETY: make_managed names a live top level this backend created on
        // the live connection; the attribute list matches its one mask bit.
        unsafe {
            if mapped { ffi::xcb_unmap_window(self.conn, xid); }
            ffi::xcb_change_window_attributes(self.conn, xid, ffi::CW_OVERRIDE_REDIRECT, attributes.as_ptr());
            ffi::xcb_flush(self.conn);
        }
        super::trace::request(hwnd, xid, "managed", format_args!("remap={mapped}"));
        Ok(mapped)
    }

    /// Map a window [`Self::make_managed`] withdrew, for the manager to show
    /// and, when `activate`, to focus. # C: O(1) requests
    pub(super) fn remap_managed(&mut self, hwnd: u32, activate: bool) {
        let Some(window) = self.windows.get_mut(&hwnd) else { return; };
        if activate { window.activation_pending = true; }
        let xid = window.xid;
        self.stamp_map_user_time(hwnd);
        // SAFETY: remap_managed names a live top level this backend created on the live connection.
        unsafe { ffi::xcb_map_window(self.conn, xid); ffi::xcb_flush(self.conn); }
    }
}
