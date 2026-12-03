//! The Title record's payload: a window's wide text as UTF-8, the encoding
//! the desktop's extended window-name property carries. A lone surrogate has
//! no UTF-8 form and becomes the replacement character.
//!
//! Window text has no length limit, so the encoding never fails: the name
//! ends at the first NUL and is cut at the last whole character within the
//! record bound. Only the name's tail is lost; whether the window's geometry
//! and visibility reach the display never depends on its text.
use alloc::vec::Vec;
use super::MAX_TITLE;

/// Encode one window's text for the Title record. # C: O(units)
pub fn encode_title(units: &[u16]) -> Vec<u8> {
    let mut title = Vec::new();
    for c in char::decode_utf16(units.iter().copied().take_while(|unit| *unit != 0)) {
        let mut buf = [0u8; 4];
        let encoded = c.unwrap_or(char::REPLACEMENT_CHARACTER).encode_utf8(&mut buf).as_bytes();
        if title.len() + encoded.len() > MAX_TITLE { break; }
        title.extend_from_slice(encoded);
    }
    title
}

#[cfg(test)]
#[path = "tests/title.rs"]
mod tests;
