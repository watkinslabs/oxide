//! Capture of a caller's security descriptor, self-relative or absolute,
//! as validated self-relative bytes for the owner that stores or checks it.

#![cfg(target_os = "oxide-kernel")]

use alloc::vec::Vec;
use ntsec::{acl::{Acl, ACL_HEADER_BYTES}, descriptor::{self, Descriptor, RELATIVE_HEADER_BYTES, SE_DACL_PRESENT, SE_SACL_PRESENT, SE_SELF_RELATIVE}, sid::{self, Sid}};

pub(crate) const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
pub(crate) const STATUS_INVALID_SECURITY_DESCR: u64 = 0xc000_0079;
pub(crate) const STATUS_UNKNOWN_REVISION: u64 = 0xc000_0058;
/// Bytes of an absolute 64-bit descriptor: revision, control, four pointers.
const ABSOLUTE_BYTES: usize = 40;
/// Largest descriptor a caller may pass.
const MAX_DESCRIPTOR: usize = 1 << 16;

/// Copy one caller descriptor, self-relative or absolute, as validated
/// self-relative bytes. # C: O(descriptor) user copies
pub(crate) fn capture(address: u64) -> Result<Vec<u8>, u64> {
    let mut header = [0u8; RELATIVE_HEADER_BYTES];
    uaccess::copy_from_user(&mut header, address).map_err(|_| STATUS_ACCESS_VIOLATION)?;
    if header[0] != descriptor::REVISION { return Err(STATUS_UNKNOWN_REVISION); }
    let control = u16::from_le_bytes([header[2], header[3]]);
    let parsed = if control & SE_SELF_RELATIVE != 0 {
        let length = descriptor::relative_length(&header, |at, len| read(address, at as u64, len)).ok_or(STATUS_ACCESS_VIOLATION)?;
        if length > MAX_DESCRIPTOR { return Err(STATUS_INVALID_SECURITY_DESCR); }
        Descriptor::decode(&read(address, 0, length).ok_or(STATUS_ACCESS_VIOLATION)?)
    } else {
        let mut absolute = [0u8; ABSOLUTE_BYTES];
        uaccess::copy_from_user(&mut absolute, address).map_err(|_| STATUS_ACCESS_VIOLATION)?;
        let pointer = |at: usize| u64::from_le_bytes(absolute[at..at + 8].try_into().unwrap_or([0; 8]));
        let owner = absolute_sid(pointer(8))?; let group = absolute_sid(pointer(16))?;
        let sacl = if control & SE_SACL_PRESENT != 0 { absolute_acl(pointer(24))? } else { None };
        let dacl = if control & SE_DACL_PRESENT != 0 { absolute_acl(pointer(32))? } else { None };
        Some(Descriptor { control, owner, group, sacl, dacl })
    };
    parsed.and_then(|sd| sd.encode()).ok_or(STATUS_INVALID_SECURITY_DESCR)
}

fn read(base: u64, at: u64, len: usize) -> Option<Vec<u8>> {
    let mut bytes = Vec::new(); bytes.try_reserve_exact(len).ok()?; bytes.resize(len, 0);
    uaccess::copy_from_user(&mut bytes, base.checked_add(at)?).ok()?; Some(bytes)
}

fn absolute_sid(address: u64) -> Result<Option<Sid>, u64> {
    if address == 0 { return Ok(None); }
    let head = read(address, 0, sid::HEADER_BYTES).ok_or(STATUS_ACCESS_VIOLATION)?;
    let length = sid::HEADER_BYTES + head[1] as usize * 4;
    let bytes = read(address, 0, length).ok_or(STATUS_ACCESS_VIOLATION)?;
    Sid::decode(&bytes).map(|(sid, _)| Some(sid)).ok_or(STATUS_INVALID_SECURITY_DESCR)
}

fn absolute_acl(address: u64) -> Result<Option<Acl>, u64> {
    if address == 0 { return Ok(None); }
    let head = read(address, 0, ACL_HEADER_BYTES).ok_or(STATUS_ACCESS_VIOLATION)?;
    let bytes = read(address, 0, u16::from_le_bytes([head[2], head[3]]) as usize).ok_or(STATUS_ACCESS_VIOLATION)?;
    Acl::decode(&bytes).map(Some).ok_or(STATUS_INVALID_SECURITY_DESCR)
}

