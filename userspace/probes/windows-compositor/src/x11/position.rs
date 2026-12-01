//! Canonical stacking projection and desktop-manager requests.
use super::{Backend, BackendError, Xid};
use crate::ffi;

/// The X stacking request one canonical insertion asks of a window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Restack { None, Raise, Lower, Below(u64) }

/// Top-level order is the window manager's: a frame reparents a managed
/// window away from root, so a client-named sibling is generally not its X
/// sibling. A top-level only asks to be raised when it becomes the topmost
/// one and never names a sibling or asks to be lowered; a child keeps the
/// complete order inside its parent X window. # C: O(1)
pub(crate) fn restack_for(insertion: u64, top_level: bool) -> Restack {
    match (insertion, top_level) {
        (0, _) | (u64::MAX, _) => Restack::Raise,
        (value, _) if value == u64::MAX - 1 => Restack::Raise,
        (1, false) => Restack::Lower,
        (sibling, false) => Restack::Below(sibling),
        (_, true) => Restack::None,
    }
}

impl Backend {
    /// Apply Curie's canonical insertion value: None=no reorder, 0=Top,
    /// 1=Bottom, MAX=Topmost, MAX-1=NotTopmost, otherwise an HWND sibling.
    /// Activation is an EWMH request; success means X accepted the request,
    /// not that a window manager has already granted focus.
    pub fn position(&mut self, hwnd: u32, insertion: Option<u64>, activate: bool) -> Result<(), BackendError> {
        let (xid, parent) = { let window = self.windows.get(&hwnd).ok_or(BackendError::InvalidCommand)?; (window.xid, window.parent) };
        let top_level = parent == self.root;
        if let Some(order) = insertion {
            if order == u64::MAX || order == u64::MAX - 1 { self.set_topmost(xid, top_level, order == u64::MAX)?; }
            match restack_for(order, top_level) {
                Restack::None => {}
                Restack::Raise => self.restack(xid, hwnd, None, ffi::STACK_ABOVE)?,
                Restack::Lower => self.restack(xid, hwnd, None, ffi::STACK_BELOW)?,
                Restack::Below(sibling_hwnd) => {
                    let sibling = u32::try_from(sibling_hwnd).map_err(|_| BackendError::InvalidCommand)?;
                    let sibling_window = self.windows.get(&sibling).ok_or(BackendError::InvalidCommand)?;
                    if sibling_window.parent != parent { return Err(BackendError::InvalidCommand); }
                    let sibling_xid = sibling_window.xid;
                    self.restack(xid, hwnd, Some(sibling_xid), ffi::STACK_BELOW)?;
                }
            }
        }
        if activate && top_level { self.request_activation(xid)?; }
        unsafe { ffi::xcb_flush(self.conn); }
        Ok(())
    }

    fn restack(&self, xid: Xid, hwnd: u32, sibling: Option<Xid>, mode: u32) -> Result<(), BackendError> {
        let mut values = [0u32; 2]; let mask = if let Some(sibling) = sibling { values[0] = sibling; values[1] = mode; ffi::CONFIGURE_SIBLING | ffi::CONFIGURE_STACK_MODE } else { values[0] = mode; ffi::CONFIGURE_STACK_MODE };
        super::trace::request(hwnd, xid, "restack", format_args!("sibling={sibling:?} mode={mode}"));
        // SAFETY: backend owns the live connection; values match the mask bit order.
        let error = unsafe { ffi::xcb_request_check(self.conn, ffi::xcb_configure_window_checked(self.conn, xid, mask, values.as_ptr())) };
        if error.is_null() { return Ok(()); }
        // SAFETY: request_check returned an owned error record, read once before free.
        let code = unsafe { let code = (*error).error_code; libc::free(error.cast()); code };
        eprintln!("windows-compositor: restack xid={xid:#x} hwnd={hwnd:#x} sibling={sibling:?} mode={mode} error={code}");
        Err(BackendError::X11)
    }

    fn set_topmost(&self, xid: Xid, top_level: bool, enabled: bool) -> Result<(), BackendError> {
        if !top_level { return Ok(()); }
        let mut event = [0u8; 32]; event[0] = ffi::CLIENT_MESSAGE; event[1] = 32; event[4..8].copy_from_slice(&xid.to_ne_bytes()); event[8..12].copy_from_slice(&self.atoms.net_wm_state.to_ne_bytes()); event[12..16].copy_from_slice(&(if enabled { 1u32 } else { 0u32 }).to_ne_bytes()); event[16..20].copy_from_slice(&self.atoms.net_wm_state_above.to_ne_bytes());
        let error = unsafe { ffi::xcb_request_check(self.conn, ffi::xcb_send_event(self.conn, 0, self.root, ffi::SUBSTRUCTURE_REDIRECT | ffi::SUBSTRUCTURE_NOTIFY, event.as_ptr() as *const libc::c_char)) };
        if error.is_null() { Ok(()) } else { unsafe { libc::free(error as *mut _); } Err(BackendError::X11) }
    }

    fn request_activation(&self, xid: Xid) -> Result<(), BackendError> {
        let mut event = [0u8; 32]; event[0] = ffi::CLIENT_MESSAGE; event[1] = 32; event[4..8].copy_from_slice(&xid.to_ne_bytes()); event[8..12].copy_from_slice(&self.atoms.net_active_window.to_ne_bytes()); event[12..16].copy_from_slice(&2u32.to_ne_bytes());
        let error = unsafe { ffi::xcb_request_check(self.conn, ffi::xcb_send_event(self.conn, 0, self.root, ffi::SUBSTRUCTURE_REDIRECT | ffi::SUBSTRUCTURE_NOTIFY, event.as_ptr() as *const libc::c_char)) };
        if error.is_null() { Ok(()) } else { unsafe { libc::free(error as *mut _); } Err(BackendError::X11) }
    }

}
