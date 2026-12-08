//! Pure NT process-parameter decoding rules shared by the kernel adapter and
//! hosted tests. User-memory copying remains in the target-gated caller.

#![cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]

use alloc::{string::String, vec::Vec};

/// Decode a UTF-16 field after its user-memory bounds have been checked.
/// # C: O(N)
pub fn decode_utf16(units: &[u16]) -> Option<String> { String::from_utf16(units).ok() }

/// Split a Windows environment block into its strings, up to the empty
/// string that terminates it. Each string is carried whole: process creation
/// copies a creator's block as it is, so an entry with no `NAME=` part (a
/// block a creator edited by hand) reaches the child unchanged rather than
/// failing the creation. `None` without the terminator or for text that is not
/// UTF-16. # C: O(N)
pub fn parse_environment(units: &[u16]) -> Option<Vec<String>> {
    let end = units.windows(2).position(|pair| pair == [0, 0])?;
    units[..end].split(|unit| *unit == 0).filter(|item| !item.is_empty()).map(decode_utf16).collect()
}

#[cfg(test)]
#[path = "tests/nt_process_parameters.rs"]
mod tests;
