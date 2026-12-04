//! `NtQueryDirectoryObject` reply: which entries of a directory listing fit
//! the caller's buffer and the bytes, status, context and returned length
//! the service reports. Pure; the syscall shim copies the result out.
//!
//! x64 layout: an array of `DIRECTORY_BASIC_INFORMATION` (two
//! `UNICODE_STRING`s, 32 bytes) for the returned entries, one zeroed record
//! ending the array, then each entry's name and type name, NUL-terminated,
//! in entry order. Entries are enumerated from `context` (0 on restart); a
//! single-entry query returns at most one and succeeds while more remain.

use alloc::{string::String, vec, vec::Vec};

pub const STATUS_SUCCESS: u32 = 0;
pub const STATUS_MORE_ENTRIES: u32 = 0x0000_0105;
pub const STATUS_NO_MORE_ENTRIES: u32 = 0x8000_001a;
pub const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;
/// `DIRECTORY_BASIC_INFORMATION` on x64.
pub const RECORD_BYTES: usize = 32;
/// Per-entry header the enumeration charges against the buffer size before
/// the records are laid out: name and type lengths, `ULONG` each.
const ENUM_HEADER_BYTES: usize = 8;

/// One query's answer.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Listing {
    pub status: u32,
    /// Bytes for the caller's buffer from its start; empty writes nothing.
    pub bytes: Vec<u8>,
    /// New enumeration context, `None` leaving the caller's untouched.
    pub context: Option<u32>,
    /// Value for the returned-length pointer.
    pub returned: u32,
}

fn units(text: &str) -> Vec<u16> { text.encode_utf16().collect() }

/// Answer a query of `entries` (name, type name) from `index` into a
/// `size`-byte buffer at user address `buffer`. # C: O(entries + bytes)
pub fn list(entries: &[(String, String)], index: usize, size: usize, single: bool, buffer: u64) -> Listing {
    let encoded: Vec<(Vec<u16>, Vec<u16>)> = entries.iter().skip(index).take(if single { 1 } else { usize::MAX })
        .map(|(name, kind)| (units(name), units(kind))).collect();
    // Enumeration: count what the buffer size admits at the compact size.
    let (mut status, mut count, mut total, mut charged) = (STATUS_SUCCESS, 0usize, 0usize, 0usize);
    for (name, kind) in &encoded {
        let bytes = (name.len() + kind.len()) * 2;
        total += bytes;
        let charge = (ENUM_HEADER_BYTES + bytes + 3) & !3;
        if charged + charge > size { status = STATUS_MORE_ENTRIES; break; }
        charged += charge;
        count += 1;
    }
    // Layout: records, terminator, string pool, as many as fit.
    let mut used = 0usize;
    let mut used_size = RECORD_BYTES;
    for (name, kind) in encoded.iter().take(count) {
        let entry = RECORD_BYTES + (name.len() + kind.len()) * 2 + 4;
        if used_size + entry > size { status = STATUS_MORE_ENTRIES; break; }
        used += 1;
        used_size += entry;
    }
    let pool = RECORD_BYTES * (used + 1);
    let mut bytes = vec![0u8; if size >= RECORD_BYTES { used_size.max(RECORD_BYTES) } else { 0 }];
    let mut head = pool;
    for (slot, (name, kind)) in encoded.iter().take(used).enumerate() {
        for (field, text) in [(0usize, name), (16, kind)] {
            let at = slot * RECORD_BYTES + field;
            let length = text.len() * 2;
            bytes[at..at + 2].copy_from_slice(&(length as u16).to_le_bytes());
            bytes[at + 2..at + 4].copy_from_slice(&(length as u16 + 2).to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&(buffer + head as u64).to_le_bytes());
            for (offset, unit) in text.iter().enumerate() { bytes[head + offset * 2..head + offset * 2 + 2].copy_from_slice(&unit.to_le_bytes()); }
            head += length + 2;
        }
    }
    if count == 0 && status == STATUS_SUCCESS {
        return Listing { status: STATUS_NO_MORE_ENTRIES, bytes, context: None, returned: RECORD_BYTES as u32 };
    }
    if single && used == 0 {
        return Listing { status: STATUS_BUFFER_TOO_SMALL, bytes, context: None, returned: (2 * RECORD_BYTES + 4 + total) as u32 };
    }
    Listing { status, bytes, context: Some((index + used) as u32), returned: head as u32 }
}

#[cfg(test)]
#[path = "nt_directory_list/tests.rs"]
mod tests;
