//! Keyboard layout ordinals: layout identity, key mapping and character
//! translation.

pub(crate) const ACTIVATE_KEYBOARD_LAYOUT: u64 = 0x1319;
pub(crate) const GET_KEYBOARD_LAYOUT: u64 = 0x1411;
pub(crate) const GET_KEYBOARD_LAYOUT_LIST: u64 = 0x1412;
pub(crate) const GET_KEYBOARD_LAYOUT_NAME: u64 = 0x1413;
pub(crate) const GET_KEY_NAME_TEXT: u64 = 0x140f;
pub(crate) const MAP_VIRTUAL_KEY_EX: u64 = 0x14b1;
pub(crate) const TO_UNICODE_EX: u64 = 0x15d1;
pub(crate) const VK_KEY_SCAN_EX: u64 = 0x15f4;

/// Key-state array the character translation reads.
pub(crate) const KEY_STATE_BYTES: usize = 256;
/// The character scan reports this when the layout produces no such character.
pub(crate) const NO_SUCH_CHARACTER: u64 = 0xffff;

/// Characters one name copy writes, given the caller's capacity. The
/// terminator always fits, so a one-character buffer answers an empty name.
/// # C: O(1)
pub(crate) fn name_copy_length(name: usize, capacity: i32) -> usize {
    if capacity <= 0 { return 0; }
    name.min(capacity as usize - 1)
}

/// Characters one translation copies into a caller buffer of `size`, and
/// whether a terminator fits after them. Nothing typed still writes one empty
/// character. # C: O(1)
pub(crate) fn copied_units(typed: usize, size: i32) -> (usize, bool) {
    let size = size.max(0) as usize;
    let copied = typed.max(1).min(size);
    (copied, size > copied)
}

#[cfg(target_os = "oxide-kernel")]
#[path = "keyboard_raw/kernel.rs"]
pub(super) mod kernel;

#[cfg(test)]
#[path = "keyboard_raw/tests.rs"]
mod tests;
