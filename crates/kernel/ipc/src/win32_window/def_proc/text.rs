//! Window text through the default procedure. The window record holds wide
//! text only; an ANSI caller's string is converted on the way in and on the
//! way out, so the record, every reader of it and the desktop's window name
//! see the same characters whichever entry set them.
use alloc::vec::Vec;
use crate::win32_text::{ansi_to_utf16, utf16_to_ansi, utf16_to_ansi_within};

/// Largest value that names a resource rather than a string address.
const RESOURCE_ID_MAX: i64 = 0xffff;
/// Bytes in one wide unit.
const WIDE_UNIT: usize = 2;

/// What a WM_SETTEXT lParam names.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum TextArgument {
    /// Null: the window keeps no text, and the message succeeds.
    Clear,
    /// A resource identifier, as a static icon or bitmap control carries in
    /// place of a name: no text is set and the message fails.
    Resource,
    /// The address of a terminated string.
    String(u64),
}

/// Classify a WM_SETTEXT lParam. # C: O(1)
pub fn set_text_argument(lparam: i64) -> TextArgument {
    match lparam { 0 => TextArgument::Clear, 1..=RESOURCE_ID_MAX => TextArgument::Resource, _ => TextArgument::String(lparam as u64) }
}

/// The wide text a caller's string stores: `raw` is the string without its
/// terminator, bytes of the ANSI code page or little-endian wide units.
/// # C: O(raw)
pub fn caller_text(raw: &[u8], ansi: bool) -> Vec<u16> {
    if ansi { return ansi_to_utf16(raw); }
    raw.chunks_exact(WIDE_UNIT).map(|unit| u16::from_le_bytes([unit[0], unit[1]])).collect()
}

/// WM_GETTEXT into a buffer of `capacity` characters of the caller's kind:
/// the bytes to store, terminator included, and the count answered, which
/// excludes it. A zero capacity stores nothing and answers zero.
/// # C: O(text)
pub fn get_text_reply(text: &[u16], capacity: u64, ansi: bool) -> Option<(Vec<u8>, u64)> {
    let room = usize::try_from(capacity.checked_sub(1)?).unwrap_or(usize::MAX);
    if ansi {
        let mut bytes = utf16_to_ansi_within(text, room);
        let count = bytes.len() as u64;
        bytes.push(0);
        return Some((bytes, count));
    }
    let count = text.len().min(room);
    let mut bytes: Vec<u8> = text[..count].iter().flat_map(|unit| unit.to_le_bytes()).collect();
    bytes.extend_from_slice(&[0; WIDE_UNIT]);
    Some((bytes, count as u64))
}

/// WM_GETTEXTLENGTH: characters of the caller's kind, terminator excluded.
/// # C: O(text)
pub fn text_length(text: &[u16], ansi: bool) -> u64 {
    if ansi { utf16_to_ansi(text).len() as u64 } else { text.len() as u64 }
}

#[cfg(test)]
#[path = "tests/text.rs"]
mod tests;
