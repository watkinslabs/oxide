//! The Title record's payload: a window's wide text as UTF-8, the encoding
//! the desktop's extended window-name property carries. A lone surrogate has
//! no UTF-8 form and becomes the replacement character.
use alloc::{string::String, vec::Vec};
use super::MAX_TITLE;

/// Encode one window's text for the Title record; `None` when it exceeds the
/// record bound or holds a NUL, which the payload cannot carry.
/// # C: O(units)
pub fn encode_title(units: &[u16]) -> Option<Vec<u8>> {
    let title = String::from_utf16_lossy(units).into_bytes();
    if title.len() > MAX_TITLE || title.contains(&0) { return None; }
    Some(title)
}

#[cfg(test)]
#[path = "tests/title.rs"]
mod tests;
