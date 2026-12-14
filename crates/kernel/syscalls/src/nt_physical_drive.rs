//! Storage-property controls owned by the block registry's first disk.

extern crate alloc;
use alloc::{vec, vec::Vec};

const STATUS_SUCCESS: u32 = 0;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
const STATUS_INVALID_DEVICE_REQUEST: u32 = 0xc000_0010;
const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002d_1400;
const STORAGE_DEVICE_PROPERTY: u32 = 0;
const STORAGE_DEVICE_SEEK_PENALTY_PROPERTY: u32 = 7;
const STORAGE_DEVICE_TRIM_PROPERTY: u32 = 8;
const PROPERTY_STANDARD_QUERY: u32 = 0;
const STORAGE_DESCRIPTOR_HEADER_BYTES: usize = 8;
const STORAGE_DEVICE_DESCRIPTOR_BYTES: usize = 40;
const DEVICE_DESCRIPTOR_BYTES: usize = 12;

pub(crate) struct Reply { pub status: u32, pub output: Vec<u8> }

fn word(input: &[u8], at: usize) -> Option<u32> {
    let bytes = input.get(at..at + 4)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn header(version: usize, size: usize) -> Vec<u8> {
    let mut out = vec![0; STORAGE_DESCRIPTOR_HEADER_BYTES];
    out[..4].copy_from_slice(&(version as u32).to_le_bytes());
    out[4..].copy_from_slice(&(size as u32).to_le_bytes());
    out
}

fn descriptor(query: u32, out_len: usize) -> Reply {
    let size = if query == STORAGE_DEVICE_PROPERTY { STORAGE_DEVICE_DESCRIPTOR_BYTES } else { DEVICE_DESCRIPTOR_BYTES };
    if out_len < STORAGE_DESCRIPTOR_HEADER_BYTES { return Reply { status: STATUS_INVALID_PARAMETER, output: Vec::new() }; }
    if out_len < size { return Reply { status: STATUS_SUCCESS, output: header(size, size) }; }
    let mut out = vec![0; size];
    out[..4].copy_from_slice(&(size as u32).to_le_bytes());
    out[4..8].copy_from_slice(&(size as u32).to_le_bytes());
    if query == STORAGE_DEVICE_PROPERTY {
        out[8] = 7;
        out[32..36].copy_from_slice(&1u32.to_le_bytes());
    }
    Reply { status: STATUS_SUCCESS, output: out }
}

/// Answer the standard storage properties used by native disk probes. # C: O(1)
pub(crate) fn ioctl(code: u32, input: &[u8], out_len: usize, _disk: &block::registry::Disk) -> Reply {
    if code != IOCTL_STORAGE_QUERY_PROPERTY { return Reply { status: STATUS_INVALID_DEVICE_REQUEST, output: Vec::new() }; }
    if input.len() < 8 || word(input, 4) != Some(PROPERTY_STANDARD_QUERY) { return Reply { status: STATUS_INVALID_PARAMETER, output: Vec::new() }; }
    match word(input, 0) {
        Some(STORAGE_DEVICE_PROPERTY) | Some(STORAGE_DEVICE_SEEK_PENALTY_PROPERTY) | Some(STORAGE_DEVICE_TRIM_PROPERTY) => descriptor(word(input, 0).unwrap(), out_len),
        _ => Reply { status: STATUS_INVALID_DEVICE_REQUEST, output: Vec::new() },
    }
}
