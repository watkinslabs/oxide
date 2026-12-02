//! Window name properties a window manager reads for a top level's title.
use super::Backend;
use crate::ffi;

impl Backend {
    /// Publish one window's name under both the conventional single-byte
    /// property and the extended UTF-8 one, and under the icon-name property
    /// beside it, which is what a window manager reads when it has no
    /// extended name to read. Publishing only the extended name leaves every
    /// manager that reads the conventional one with a nameless window.
    /// # C: O(N_units)
    pub(super) fn publish_title(&self, xid: ffi::Window, title: &[u16]) {
        let text = String::from_utf16_lossy(title);
        let utf8 = text.as_bytes();
        let (kind, bytes) = match crate::protocol::encode_wm_name(title) {
            crate::protocol::TitleEncoding::Latin1(bytes) => (ffi::ATOM_STRING, bytes),
            crate::protocol::TitleEncoding::Utf8(bytes) => (self.atoms.utf8_string, bytes),
        };
        // SAFETY: publish_title passes the live backend connection, an XID it created and buffers outliving the calls.
        unsafe {
            ffi::xcb_change_property(self.conn, ffi::PROP_MODE_REPLACE, xid, self.atoms.net_wm_name, self.atoms.utf8_string, 8, utf8.len() as u32, utf8.as_ptr() as *const _);
            ffi::xcb_change_property(self.conn, ffi::PROP_MODE_REPLACE, xid, ffi::ATOM_WM_NAME, kind, 8, bytes.len() as u32, bytes.as_ptr() as *const _);
            ffi::xcb_change_property(self.conn, ffi::PROP_MODE_REPLACE, xid, ffi::ATOM_WM_ICON_NAME, kind, 8, bytes.len() as u32, bytes.as_ptr() as *const _);
            ffi::xcb_flush(self.conn);
        }
    }
}
