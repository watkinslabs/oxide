//! Window-manager activation of managed top levels: the map-time
//! `_NET_WM_USER_TIME` a window carries, which mapped windows the manager
//! shows, and `_NET_ACTIVE_WINDOW` requests held until it does.
//!
//! The application has already decided which window is active. The manager is
//! told that decision as a pager would tell it, with no timestamp, and a window
//! mapped to be active carries no user time. Stamping either with this
//! client's last input time asks the manager to judge the decision against
//! input times it records itself; whenever its record is newer than the input
//! this client last saw, it keeps focus on the owner and Esc never reaches the
//! dialog.
use super::{Backend, BackendError, Xid};
use crate::ffi;

/// `_NET_ACTIVE_WINDOW` source indication for a pager or other agent acting
/// for the user.
pub(crate) const SOURCE_PAGER: u32 = 2;
/// The X `CurrentTime` timestamp.
pub(crate) const CURRENT_TIME: u32 = 0;

/// `_NET_WM_USER_TIME` a managed top level is mapped with: none when the map
/// activates it, so the manager focuses it on map; zero when it does not, so
/// the manager leaves focus where it is. # C: O(1)
pub(crate) fn map_user_time(activating: bool) -> Option<u32> { if activating { None } else { Some(0) } }

/// The five `_NET_ACTIVE_WINDOW` data words: source, timestamp and the
/// requestor's currently active window (none). # C: O(1)
pub(crate) fn active_window_data() -> [u32; 5] { [SOURCE_PAGER, CURRENT_TIME, 0, 0, 0] }

impl Backend {
    /// Map or unmap notification for a window this backend owns. A MapNotify
    /// for a managed window means the manager now shows it, so an activation
    /// held for it is sent. # C: O(log N_windows)
    pub(super) fn note_map_state(&mut self, bytes: &[u8]) {
        if !matches!(bytes[0] & 0x7f, ffi::MAP_NOTIFY | ffi::UNMAP_NOTIFY) { return; }
        let mapped = bytes[0] & 0x7f == ffi::MAP_NOTIFY;
        let xid = u32::from_ne_bytes(bytes[8..12].try_into().unwrap_or([0; 4]));
        let Some(hwnd) = self.xid_to_hwnd.get(&xid).copied() else { return; };
        if let Some(window) = self.windows.get_mut(&hwnd) { window.viewable = mapped; }
        if mapped { self.release_map_paint(hwnd); self.activate_if_pending(hwnd); }
    }

    /// Set the user time a map is about to carry, from whether an activation
    /// is held for the window. Precedes the map request. # C: O(log N_windows)
    pub(super) fn stamp_map_user_time(&self, hwnd: u32) {
        let Some(window) = self.windows.get(&hwnd) else { return; };
        // SAFETY: stamp_map_user_time passes the live backend connection and an XID this backend created.
        unsafe { match map_user_time(window.activation_pending) {
            None => { ffi::xcb_delete_property(self.conn, window.xid, self.atoms.net_wm_user_time); }
            Some(time) => { ffi::xcb_change_property(self.conn, ffi::PROP_MODE_REPLACE, window.xid, self.atoms.net_wm_user_time, ffi::ATOM_CARDINAL, 32, 1, (&time as *const u32).cast()); }
        } }
    }

    /// Send the activation deferred until the window manager mapped this
    /// window: it ignores activation of a window it does not manage yet. # C: O(log N_windows)
    pub(super) fn activate_if_pending(&mut self, hwnd: u32) {
        let Some(window) = self.windows.get_mut(&hwnd) else { return; };
        if !std::mem::take(&mut window.activation_pending) { return; }
        let xid = window.xid;
        if let Err(error) = self.request_activation(xid) { eprintln!("windows-compositor: deferred activation hwnd={hwnd:#x} error={error:?}"); }
    }

    /// Ask the window manager to activate `xid`. # C: O(1)
    pub(super) fn request_activation(&self, xid: Xid) -> Result<(), BackendError> {
        let mut event = [0u8; 32]; event[0] = ffi::CLIENT_MESSAGE; event[1] = 32; event[4..8].copy_from_slice(&xid.to_ne_bytes()); event[8..12].copy_from_slice(&self.atoms.net_active_window.to_ne_bytes());
        for (slot, word) in active_window_data().iter().enumerate() { event[12 + slot * 4..16 + slot * 4].copy_from_slice(&word.to_ne_bytes()); }
        super::trace::request(self.xid_to_hwnd.get(&xid).copied().unwrap_or(0), xid, "activate", format_args!("source={SOURCE_PAGER}"));
        // SAFETY: request_activation passes the live backend connection and a 32-byte client-message event.
        let error = unsafe { ffi::xcb_request_check(self.conn, ffi::xcb_send_event(self.conn, 0, self.root, ffi::SUBSTRUCTURE_REDIRECT | ffi::SUBSTRUCTURE_NOTIFY, event.as_ptr() as *const libc::c_char)) };
        if error.is_null() { return Ok(()); }
        // SAFETY: request_check returned an owned error record, released exactly once.
        unsafe { libc::free(error.cast()); }
        Err(BackendError::X11)
    }
}

#[cfg(test)]
#[path = "../tests/activation.rs"]
mod tests;
