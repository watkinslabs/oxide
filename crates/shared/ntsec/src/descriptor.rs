//! Self-relative security descriptor codec, query selection and set merge.

use alloc::vec::Vec;
use crate::{acl::Acl, sid::Sid};

/// `SECURITY_DESCRIPTOR_REVISION`.
pub const REVISION: u8 = 1;
/// `sizeof(SECURITY_DESCRIPTOR_RELATIVE)`.
pub const RELATIVE_HEADER_BYTES: usize = 20;

/// `SECURITY_DESCRIPTOR_CONTROL` bits.
pub const SE_OWNER_DEFAULTED: u16 = 0x0001;
pub const SE_GROUP_DEFAULTED: u16 = 0x0002;
pub const SE_DACL_PRESENT: u16 = 0x0004;
pub const SE_DACL_DEFAULTED: u16 = 0x0008;
pub const SE_SACL_PRESENT: u16 = 0x0010;
pub const SE_SACL_DEFAULTED: u16 = 0x0020;
pub const SE_DACL_AUTO_INHERIT_REQ: u16 = 0x0100;
pub const SE_SACL_AUTO_INHERIT_REQ: u16 = 0x0200;
pub const SE_DACL_AUTO_INHERITED: u16 = 0x0400;
pub const SE_SACL_AUTO_INHERITED: u16 = 0x0800;
pub const SE_DACL_PROTECTED: u16 = 0x1000;
pub const SE_SACL_PROTECTED: u16 = 0x2000;
pub const SE_SELF_RELATIVE: u16 = 0x8000;
const DACL_CONTROL: u16 = SE_DACL_PRESENT | SE_DACL_DEFAULTED | SE_DACL_AUTO_INHERITED | SE_DACL_PROTECTED;
const SACL_CONTROL: u16 = SE_SACL_PRESENT | SE_SACL_DEFAULTED | SE_SACL_AUTO_INHERITED | SE_SACL_PROTECTED;

/// `SECURITY_INFORMATION` bits.
pub const OWNER_SECURITY_INFORMATION: u32 = 0x1;
pub const GROUP_SECURITY_INFORMATION: u32 = 0x2;
pub const DACL_SECURITY_INFORMATION: u32 = 0x4;
pub const SACL_SECURITY_INFORMATION: u32 = 0x8;
pub const LABEL_SECURITY_INFORMATION: u32 = 0x10;

/// A security descriptor. `dacl == None` with `SE_DACL_PRESENT` set is a
/// NULL DACL, which grants every access.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Descriptor { pub control: u16, pub owner: Option<Sid>, pub group: Option<Sid>, pub sacl: Option<Acl>, pub dacl: Option<Acl> }

impl Descriptor {
    /// Whether the DACL is present (it may still be NULL). # C: O(1)
    pub fn dacl_present(&self) -> bool { self.control & SE_DACL_PRESENT != 0 }

    /// Decode a self-relative descriptor (`RtlValidRelativeSecurityDescriptor`):
    /// revision, self-relative bit, and every non-zero offset naming a valid
    /// component inside `bytes`. # C: O(bytes)
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < RELATIVE_HEADER_BYTES || bytes[0] != REVISION { return None; }
        let control = u16::from_le_bytes([bytes[2], bytes[3]]);
        if control & SE_SELF_RELATIVE == 0 { return None; }
        let offset = |at: usize| u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize;
        let component = |at: usize| -> Option<Option<&[u8]>> {
            match offset(at) { 0 => Some(None), off if off >= RELATIVE_HEADER_BYTES && off < bytes.len() => Some(Some(&bytes[off..])), _ => None }
        };
        let owner = match component(4)? { Some(data) => Some(Sid::decode(data)?.0), None => None };
        let group = match component(8)? { Some(data) => Some(Sid::decode(data)?.0), None => None };
        let sacl = match component(12)? { Some(data) if control & SE_SACL_PRESENT != 0 => Some(Acl::decode(data)?), _ => None };
        let dacl = match component(16)? { Some(data) if control & SE_DACL_PRESENT != 0 => Some(Acl::decode(data)?), _ => None };
        Some(Self { control: control & !SE_SELF_RELATIVE, owner, group, sacl, dacl })
    }

    /// Encode self-relative, components in SACL, DACL, owner, group order.
    /// `None` when an ACL exceeds its size field. # C: O(bytes)
    pub fn encode(&self) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(RELATIVE_HEADER_BYTES);
        out.push(REVISION); out.push(0);
        out.extend_from_slice(&(self.control | SE_SELF_RELATIVE).to_le_bytes());
        out.resize(RELATIVE_HEADER_BYTES, 0);
        let place = |out: &mut Vec<u8>, field: usize| { let at = out.len() as u32; out[field..field + 4].copy_from_slice(&at.to_le_bytes()); };
        if let Some(acl) = self.sacl.as_ref().filter(|_| self.control & SE_SACL_PRESENT != 0) { place(&mut out, 12); acl.encode_into(&mut out)?; }
        if let Some(acl) = self.dacl.as_ref().filter(|_| self.dacl_present()) { place(&mut out, 16); acl.encode_into(&mut out)?; }
        if let Some(owner) = &self.owner { place(&mut out, 4); owner.encode_into(&mut out); }
        if let Some(group) = &self.group { place(&mut out, 8); group.encode_into(&mut out); }
        Some(out)
    }

    /// The parts `info` names, as a query answers them. # C: O(bytes)
    pub fn select(&self, info: u32) -> Self {
        let mut control = 0;
        let owner = if info & OWNER_SECURITY_INFORMATION != 0 { control |= self.control & SE_OWNER_DEFAULTED; self.owner.clone() } else { None };
        let group = if info & GROUP_SECURITY_INFORMATION != 0 { control |= self.control & SE_GROUP_DEFAULTED; self.group.clone() } else { None };
        let dacl = if info & DACL_SECURITY_INFORMATION != 0 { control |= self.control & DACL_CONTROL; self.dacl.clone() } else { None };
        let sacl = if info & (SACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION) != 0 { control |= self.control & SACL_CONTROL; self.sacl.clone() } else { None };
        Self { control, owner, group, sacl, dacl }
    }

    /// Replace the parts `info` names with `incoming`'s. A part `incoming`
    /// leaves absent is left unchanged for owner and group (a set must name
    /// one); the DACL and SACL take `incoming`'s presence bits. # C: O(bytes)
    pub fn apply(&mut self, info: u32, incoming: &Self) {
        if info & OWNER_SECURITY_INFORMATION != 0 { if let Some(owner) = &incoming.owner { self.owner = Some(owner.clone()); self.control &= !SE_OWNER_DEFAULTED; } }
        if info & GROUP_SECURITY_INFORMATION != 0 { if let Some(group) = &incoming.group { self.group = Some(group.clone()); self.control &= !SE_GROUP_DEFAULTED; } }
        if info & DACL_SECURITY_INFORMATION != 0 {
            self.control = (self.control & !DACL_CONTROL) | (incoming.control & DACL_CONTROL);
            self.dacl = incoming.dacl.clone();
        }
        if info & SACL_SECURITY_INFORMATION != 0 {
            self.control = (self.control & !SACL_CONTROL) | (incoming.control & SACL_CONTROL);
            self.sacl = incoming.sacl.clone();
        }
    }
}

/// Length of a self-relative descriptor from its header and the components
/// it names (`RtlLengthSecurityDescriptor`), reading through `read`, which
/// returns the bytes at an offset. # C: O(1) reads
pub fn relative_length(header: &[u8; RELATIVE_HEADER_BYTES], mut read: impl FnMut(usize, usize) -> Option<Vec<u8>>) -> Option<usize> {
    let control = u16::from_le_bytes([header[2], header[3]]);
    let offset = |at: usize| u32::from_le_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]]) as usize;
    let mut end = RELATIVE_HEADER_BYTES;
    for field in [4, 8] {
        let off = offset(field);
        if off == 0 { continue; }
        let head = read(off, crate::sid::HEADER_BYTES)?;
        end = end.max(off + crate::sid::HEADER_BYTES + head[1] as usize * 4);
    }
    for (field, bit) in [(12, SE_SACL_PRESENT), (16, SE_DACL_PRESENT)] {
        let off = offset(field);
        if off == 0 || control & bit == 0 { continue; }
        let head = read(off, crate::acl::ACL_HEADER_BYTES)?;
        end = end.max(off + u16::from_le_bytes([head[2], head[3]]) as usize);
    }
    Some(end)
}
