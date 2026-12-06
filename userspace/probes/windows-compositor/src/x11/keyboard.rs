//! Keys and keymap of the X display. A key event becomes the physical scan
//! code it was, with the lock keys X had on before it; the keymap, and every
//! change of the group in effect, is published as the keymap record.

use std::ffi::CStr;
use super::{ffi, Backend, BridgeEvent, InputEvent};
use crate::keyboard::{evdev_x11_scan, key_flags, lock_bits};
use syscall::nt_compositor::keymap::Keymap;

const XKB_STATE_LAYOUT_EFFECTIVE: u32 = 1 << 7;
const RULES_NAMES: &str = "_XKB_RULES_NAMES";
/// Longest rules-names property read, in 32-bit units.
const RULES_NAMES_UNITS: u32 = 1024;

/// The locale whose compose table dead keys compose with. # C: O(1)
fn compose_locale() -> std::ffi::CString {
    let value = ["LC_ALL", "LC_CTYPE", "LANG"].iter().filter_map(|name| std::env::var(name).ok()).find(|value| !value.is_empty());
    std::ffi::CString::new(value.unwrap_or_else(|| "C".into())).unwrap_or_else(|_| c"C".into())
}

/// # C: O(1)
fn led(state: *mut ffi::XkbState, name: &CStr) -> bool {
    // SAFETY: xkb_state_led_name_is_active reads the live state and a NUL-terminated name.
    unsafe { ffi::xkb_state_led_name_is_active(state, name.as_ptr()) > 0 }
}

/// Ask the display for detectable auto-repeat and answer whether it is in
/// effect: a held key then repeats as further presses with no release until
/// the key goes up, which is the key-message stream a Windows keyboard
/// produces (a repeat is a press with the previous-state bit set). Without
/// it the display reports every repeat as a release and a press, and a held
/// key reads as tapped. # C: O(1) round trips: 1
pub(super) fn detectable_auto_repeat(conn: *mut ffi::Connection) -> bool {
    let flag = ffi::XKB_PER_CLIENT_DETECTABLE_AUTO_REPEAT;
    // SAFETY: the request names this live connection's core keyboard; the
    // reply is xcb's allocation for this caller, read once and freed once.
    unsafe {
        let cookie = ffi::xcb_xkb_per_client_flags(conn, ffi::XKB_USE_CORE_KBD, flag, flag, 0, 0, 0);
        let reply = ffi::xcb_xkb_per_client_flags_reply(conn, cookie, std::ptr::null_mut());
        if reply.is_null() { return false; }
        let on = (*reply).value & flag != 0;
        libc::free(reply as *mut libc::c_void);
        on
    }
}

impl Backend {
    /// The group names X publishes with its rules: `layout[:variant]` each.
    /// # C: O(N_value) + one round trip
    fn group_names(&self) -> Vec<Vec<u8>> {
        let Ok(atom) = super::intern(self.conn, RULES_NAMES) else { return Vec::new(); };
        // SAFETY: get_property is a plain request on the live connection; the
        // reply is read within its reported length and freed once.
        unsafe {
            let cookie = ffi::xcb_get_property(self.conn, 0, self.root, atom, ffi::ATOM_STRING, 0, RULES_NAMES_UNITS);
            let reply = ffi::xcb_get_property_reply(self.conn, cookie, std::ptr::null_mut());
            if reply.is_null() { return Vec::new(); }
            let len = ffi::xcb_get_property_value_length(reply).max(0) as usize;
            let value = std::slice::from_raw_parts(ffi::xcb_get_property_value(reply) as *const u8, len).to_vec();
            libc::free(reply as *mut _);
            crate::keymap::rules_layout_names(&value)
        }
    }

    /// The group the display has in effect. # C: O(1)
    fn group(&self) -> u32 {
        // SAFETY: serialize_layout reads the live state.
        unsafe { ffi::xkb_state_serialize_layout(self.state, XKB_STATE_LAYOUT_EFFECTIVE) }
    }

    /// The display's keymap record, built once and re-sent with the group
    /// in effect. # C: O(keymap description)
    pub(super) fn keymap_event(&mut self) -> Option<BridgeEvent> {
        if self.layouts.is_none() {
            let locale = compose_locale();
            // SAFETY: the compose table is built from the live context and a NUL-terminated locale; released once below.
            let table = unsafe { ffi::xkb_compose_table_new_from_locale(self.context, locale.as_ptr(), 0) };
            self.layouts = crate::keymap::describe(self.keymap, &self.group_names(), 0, table);
            // SAFETY: the compose table created above is released exactly once.
            if !table.is_null() { unsafe { ffi::xkb_compose_table_unref(table); } }
        }
        let group = self.group();
        let layouts = self.layouts.as_mut()?;
        layouts.active = group.min(layouts.layouts.len().saturating_sub(1) as u32);
        Some(BridgeEvent::Keymap(Keymap::clone(layouts)))
    }

    /// One X key event as the key record reports it. A change of the group
    /// in effect is published as a keymap record, ahead of the key.
    /// # C: O(1), or the keymap record on a group change
    pub(super) fn map_key(&mut self, hwnd: u32, press: bool, keycode: u8) -> Option<BridgeEvent> {
        let locks = lock_bits(led(self.state, c"Caps Lock"), led(self.state, c"Num Lock"), led(self.state, c"Scroll Lock"));
        let before = self.group();
        // SAFETY: xkb_state_update_key uses the event's keycode on the live state.
        unsafe { ffi::xkb_state_update_key(self.state, keycode as u32, if press { 1 } else { 0 }); }
        let was_down = self.down_keys.get(&keycode).copied().unwrap_or(false);
        if press { self.down_keys.insert(keycode, true); } else { self.down_keys.remove(&keycode); }
        let key = evdev_x11_scan(keycode as u32).map(|scan| BridgeEvent::Input(InputEvent::Scan { hwnd, press, scan, modifiers: key_flags(press, was_down), locks }));
        if self.group() == before { return key; }
        let keymap = self.keymap_event();
        if keymap.is_none() { return key; }
        if let Some(key) = key { self.pending.push_back(key); }
        keymap
    }
}
