//! evdev-X11 keycodes to the physical scan codes a key record carries. The
//! display reports which key moved and the lock keys it has on; which virtual
//! key that is and what it types belong to the kernel's keyboard layout, built
//! from the keymap this side publishes (`keymap`).

use syscall::nt_compositor::keymap::{SCAN_E0, SCAN_E1, LOCK_CAPS, LOCK_NUM, LOCK_SCROLL};

/// Key-lParam previous-state bit: the key was already down.
pub const KEY_PREVIOUS: u32 = 1 << 30;
const X11_EVDEV_OFFSET: u32 = 8;
/// evdev keys whose scan code is their own number (Escape through keypad
/// decimal).
const LAST_DIRECT_KEY: u32 = 83;

/// Physical scan code of one evdev-X11 keycode: E0 keys carry `SCAN_E0`, the
/// Pause key `SCAN_E1`. Requires the evdev XKB keycode mapping, not arbitrary
/// X server keycodes; an unknown physical key has no fabricated scan code.
/// # C: O(1)
pub fn evdev_x11_scan(keycode: u32) -> Option<u32> {
    let key = keycode.checked_sub(X11_EVDEV_OFFSET)?;
    Some(match key {
        1..=LAST_DIRECT_KEY | 86..=88 => key,
        89 => 0x73, 90 | 91 | 93 => 0x70, 92 => 0x79, 94 => 0x7b,
        96 => SCAN_E0 | 0x1c, 97 => SCAN_E0 | 0x1d, 98 => SCAN_E0 | 0x35, 99 => SCAN_E0 | 0x37, 100 => SCAN_E0 | 0x38,
        102 => SCAN_E0 | 0x47, 103 => SCAN_E0 | 0x48, 104 => SCAN_E0 | 0x49, 105 => SCAN_E0 | 0x4b, 106 => SCAN_E0 | 0x4d,
        107 => SCAN_E0 | 0x4f, 108 => SCAN_E0 | 0x50, 109 => SCAN_E0 | 0x51, 110 => SCAN_E0 | 0x52, 111 => SCAN_E0 | 0x53,
        113 => SCAN_E0 | 0x20, 114 => SCAN_E0 | 0x2e, 115 => SCAN_E0 | 0x30, 116 => SCAN_E0 | 0x5e,
        119 => SCAN_E1 | 0x1d, 121 => 0x7e, 124 => 0x7d,
        125 => SCAN_E0 | 0x5b, 126 => SCAN_E0 | 0x5c, 127 => SCAN_E0 | 0x5d,
        _ => return None,
    })
}

/// Wire modifier word: the previous-state bit only. The caller supplies the
/// key's previous physical state, not the pre-event X11 state mask; the Alt
/// context bit is the kernel's, decided against the key state it keeps.
/// # C: O(1)
pub fn key_flags(pressed: bool, was_down: bool) -> u32 { if was_down || !pressed { KEY_PREVIOUS } else { 0 } }

/// Lock-key word from the display's lock indicators. # C: O(1)
pub fn lock_bits(caps: bool, num: bool, scroll: bool) -> u32 {
    (if caps { LOCK_CAPS } else { 0 }) | (if num { LOCK_NUM } else { 0 }) | (if scroll { LOCK_SCROLL } else { 0 })
}

#[cfg(test)]
#[path = "tests/keyboard.rs"]
mod tests;
