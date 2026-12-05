//! The security descriptor reported for an object that stores none: owner
//! and group are the caller's identity, and the DACL grants every right to
//! Everyone. Ungated so the record is tested hosted.

extern crate alloc;
use alloc::{vec, vec::Vec};

pub(crate) const OWNER: u32 = 0x0000_0001;
pub(crate) const GROUP: u32 = 0x0000_0002;
pub(crate) const DACL: u32 = 0x0000_0004;
const SECURITY_DESCRIPTOR_REVISION: u8 = 1;
const SELF_RELATIVE: u16 = 0x8000;
const DACL_PRESENT: u16 = 0x0004;
/// Fixed self-relative descriptor header.
const HEADER_BYTES: usize = 20;
/// Every specific and standard right of every object type.
pub(crate) const FULL_ACCESS: u32 = 0x001f_01ff;

/// Self-relative descriptor holding the parts `info` asks for. # C: O(1)
pub(crate) fn descriptor_bytes(info: u32, uid: u32, gid: u32) -> Vec<u8> {
    let owner = (info & OWNER != 0).then(|| ntsec::sid::unix_id(uid).to_vec());
    let group = (info & GROUP != 0).then(|| ntsec::sid::unix_id(gid).to_vec());
    let dacl = (info & DACL != 0).then(|| {
        let mut out = Vec::new();
        let _ = ntsec::Acl::new(vec![ntsec::Ace::allow(0, FULL_ACCESS, ntsec::sid::everyone())]).encode_into(&mut out);
        out
    });
    let mut out = vec![0u8; HEADER_BYTES];
    let mut offset = HEADER_BYTES as u32;
    out[0] = SECURITY_DESCRIPTOR_REVISION;
    let control = SELF_RELATIVE | if dacl.is_some() { DACL_PRESENT } else { 0 };
    out[2..4].copy_from_slice(&control.to_le_bytes());
    for (field, data) in [(4usize, owner), (8, group), (16, dacl)] {
        if let Some(data) = data { out[field..field + 4].copy_from_slice(&offset.to_le_bytes()); out.extend_from_slice(&data); offset += data.len() as u32; }
    }
    out
}

#[cfg(test)]
#[path = "tests/nt_default_descriptor.rs"]
mod tests;
