//! `SystemHandleInformation` (16) and `SystemExtendedHandleInformation`
//! (64): every handle of every process, as the object server lists them.
//! Ungated so the record layout and size ladder are hosted-tested.

extern crate alloc;
use alloc::vec::Vec;
use super::status::{ACCESS_VIOLATION, INFO_LENGTH_MISMATCH, SUCCESS};

/// One listed handle.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct Handle { pub owner: u32, pub handle: u32, pub access: u32, pub type_index: u16, pub inherit: bool, pub protect: bool }

/// `OBJ_PROTECT_CLOSE` and `OBJ_INHERIT`, the attribute bits a listed handle carries.
const OBJ_PROTECT_CLOSE: u32 = 0x1;
const OBJ_INHERIT: u32 = 0x2;
/// x64 `SYSTEM_HANDLE_INFORMATION`: count, padding, then 24-byte entries.
const PLAIN_HEADER: usize = 8;
const PLAIN_ENTRY: usize = 24;
/// x64 `SYSTEM_HANDLE_INFORMATION_EX`: count, reserved, then 40-byte entries.
const EXTENDED_HEADER: usize = 16;
const EXTENDED_ENTRY: usize = 40;

impl Handle {
    fn attributes(&self) -> u32 { (if self.inherit { OBJ_INHERIT } else { 0 }) | (if self.protect { OBJ_PROTECT_CLOSE } else { 0 }) }
}

/// The record for `handles` in a buffer of `length` at user address `info`
/// (null: 0): a buffer shorter than the header and one entry is
/// `STATUS_INFO_LENGTH_MISMATCH` reporting nothing; a null buffer past that
/// an access violation; one too short for every entry the mismatch, with
/// the length the list needs. Returns bytes, reported length, status.
/// # C: O(handles)
pub fn encode(handles: &[Handle], extended: bool, info: u64, length: u32) -> (Vec<u8>, u32, u64) {
    let (header, entry) = if extended { (EXTENDED_HEADER, EXTENDED_ENTRY) } else { (PLAIN_HEADER, PLAIN_ENTRY) };
    let length = length as usize;
    if length < header + entry { return (Vec::new(), 0, INFO_LENGTH_MISMATCH); }
    if info == 0 { return (Vec::new(), 0, ACCESS_VIOLATION); }
    let needed = header + entry * handles.len();
    if needed > length { return (Vec::new(), needed as u32, INFO_LENGTH_MISMATCH); }
    let mut out = Vec::with_capacity(needed);
    if extended {
        out.extend_from_slice(&(handles.len() as u64).to_le_bytes()); out.extend_from_slice(&0u64.to_le_bytes());
        for handle in handles {
            out.extend_from_slice(&0u64.to_le_bytes());
            out.extend_from_slice(&u64::from(handle.owner).to_le_bytes());
            out.extend_from_slice(&u64::from(handle.handle).to_le_bytes());
            out.extend_from_slice(&handle.access.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&handle.type_index.to_le_bytes());
            out.extend_from_slice(&handle.attributes().to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
        }
    } else {
        out.extend_from_slice(&(handles.len() as u32).to_le_bytes()); out.extend_from_slice(&0u32.to_le_bytes());
        for handle in handles {
            out.extend_from_slice(&handle.owner.to_le_bytes());
            out.push(handle.type_index as u8);
            out.push(handle.attributes() as u8);
            out.extend_from_slice(&(handle.handle as u16).to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
            out.extend_from_slice(&handle.access.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
        }
    }
    (out, needed as u32, SUCCESS)
}

#[cfg(test)]
#[path = "tests/system_handles.rs"]
mod tests;
