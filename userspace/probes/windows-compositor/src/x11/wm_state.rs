//! A managed top level's window-manager state: `_MOTIF_WM_HINTS`
//! decorations and the `_NET_WM_STATE` fullscreen and maximized members, as
//! the reference X11 driver sets them. An unmapped window carries the state
//! as its property, read when it maps; a mapped one asks the manager with a
//! `_NET_WM_STATE` client message per changed member.
use super::{Backend, BackendError};
use crate::ffi;
use syscall::nt_compositor::wm_state::{WmState, FULLSCREEN, MAXIMIZED, MWM_HINTS_DECORATIONS};

/// `_NET_WM_STATE` client-message actions.
const NET_WM_STATE_REMOVE: u32 = 0;
const NET_WM_STATE_ADD: u32 = 1;

impl Backend {
    /// Apply `value` to a managed top level; an unmanaged window has no
    /// manager to tell. # C: O(1) requests
    /// A fullscreen top level is managed (`managed_switch`); one that was
    /// mapped unmanaged is mapped again once its state property is set.
    pub(super) fn set_wm_state(&mut self, hwnd: u32, value: WmState) -> Result<(), BackendError> {
        let remap = value.state & FULLSCREEN != 0 && self.make_managed(hwnd)?;
        self.apply_wm_state(hwnd, value)?;
        if remap { self.remap_managed(hwnd, false); }
        Ok(())
    }

    fn apply_wm_state(&mut self, hwnd: u32, value: WmState) -> Result<(), BackendError> {
        let window = self.windows.get_mut(&hwnd).ok_or(BackendError::InvalidCommand)?;
        if !window.managed || window.wm_state == Some(value) { return Ok(()); }
        let previous = window.wm_state.replace(value).unwrap_or_default();
        let (xid, viewable) = (window.xid, window.viewable);
        let hints = [MWM_HINTS_DECORATIONS, 0, value.decorations, 0, 0];
        // SAFETY: set_wm_state passes the live backend connection, an XID it created and buffers outliving the calls.
        unsafe { ffi::xcb_change_property(self.conn, ffi::PROP_MODE_REPLACE, xid, self.atoms.motif_wm_hints, self.atoms.motif_wm_hints, 32, hints.len() as u32, hints.as_ptr().cast()); }
        let members = [(FULLSCREEN, [self.atoms.net_wm_state_fullscreen, 0]), (MAXIMIZED, [self.atoms.net_wm_state_maximized_vert, self.atoms.net_wm_state_maximized_horz])];
        if !viewable {
            let atoms: Vec<ffi::Atom> = members.iter().filter(|(bit, _)| value.state & bit != 0).flat_map(|(_, atoms)| atoms.iter().copied().filter(|atom| *atom != 0)).collect();
            // SAFETY: as above; `atoms` outlives the call.
            unsafe { ffi::xcb_change_property(self.conn, ffi::PROP_MODE_REPLACE, xid, self.atoms.net_wm_state, ffi::ATOM_ATOM, 32, atoms.len() as u32, atoms.as_ptr().cast()); }
        } else {
            for (bit, [first, second]) in members {
                if (previous.state ^ value.state) & bit == 0 { continue; }
                let action = if value.state & bit != 0 { NET_WM_STATE_ADD } else { NET_WM_STATE_REMOVE };
                let mut event = [0u8; 32];
                event[0] = ffi::CLIENT_MESSAGE; event[1] = 32;
                event[4..8].copy_from_slice(&xid.to_ne_bytes());
                event[8..12].copy_from_slice(&self.atoms.net_wm_state.to_ne_bytes());
                event[12..16].copy_from_slice(&action.to_ne_bytes());
                event[16..20].copy_from_slice(&first.to_ne_bytes());
                event[20..24].copy_from_slice(&second.to_ne_bytes());
                // Source indication 1: a normal application.
                event[24..28].copy_from_slice(&1u32.to_ne_bytes());
                // SAFETY: as above; the event buffer outlives the call.
                unsafe { ffi::xcb_send_event(self.conn, 0, self.root, ffi::SUBSTRUCTURE_REDIRECT | ffi::SUBSTRUCTURE_NOTIFY, event.as_ptr() as *const libc::c_char); }
            }
        }
        // SAFETY: as above.
        unsafe { ffi::xcb_flush(self.conn); }
        Ok(())
    }
}
