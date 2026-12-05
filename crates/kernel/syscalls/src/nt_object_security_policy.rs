//! What `NtQuerySecurityObject` and `NtSetSecurityObject` answer for an
//! object, and the descriptor an object without a stored one reports.
//! Ungated so each answer is tested hosted.
//!
//! A query reads the object's descriptor and selects the parts asked for
//! (`ntsec::Descriptor::select`); an object holding none answers an empty
//! self-relative descriptor. A process holding none reports the process
//! default; a file reports the descriptor its mode reads.

extern crate alloc;
use alloc::vec::Vec;
use ntsec::{access::{SYNCHRONIZE, STANDARD_RIGHTS_REQUIRED}, acl::{Ace, Acl, CONTAINER_INHERIT_ACE, INHERIT_ONLY_ACE}, descriptor::*, sid, Descriptor};

/// `GENERIC_READ`.
const GENERIC_READ: u32 = ntsec::access::GENERIC_READ;
/// Every process right.
const PROCESS_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0xffff;
/// Every security-information bit a query or set may name.
#[cfg(test)]
pub(crate) const VALID_INFORMATION: u32 = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION
    | DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;

/// Self-relative bytes a query of `info` answers for an object whose
/// descriptor is `sd`. None is the empty descriptor: the header alone,
/// self-relative, no part. # C: O(descriptor)
pub(crate) fn answer(sd: Option<&Descriptor>, info: u32) -> Vec<u8> {
    let empty = Descriptor { control: 0, owner: None, group: None, sacl: None, dacl: None };
    let selected = sd.map_or(empty, |sd| sd.select(info));
    selected.encode().unwrap_or_default()
}

/// The descriptor a process reports while none is stored: owned by
/// Administrators with group Domain Users; Domain Users may read its child
/// containers, Administrators hold every right. # C: O(1)
pub(crate) fn process_default() -> Descriptor {
    let dacl = Acl::new(alloc::vec![
        Ace::allow(INHERIT_ONLY_ACE | CONTAINER_INHERIT_ACE, GENERIC_READ, sid::domain_users()),
        Ace::allow(0, PROCESS_ALL_ACCESS, sid::administrators()),
    ]);
    Descriptor { control: SE_DACL_PRESENT, owner: Some(sid::administrators()), group: Some(sid::domain_users()), sacl: None, dacl: Some(dacl) }
}

/// Every specific and standard right of every object type.
const FULL_ACCESS: u32 = 0x001f_01ff;

/// The record `RtlNewSecurityObject` hands back: owned by the caller's uid
/// with its gid as group, Everyone holding every right. # C: O(1)
pub(crate) fn new_object_record(uid: u32, gid: u32) -> Vec<u8> {
    let dacl = Acl::new(alloc::vec![Ace::allow(0, FULL_ACCESS, sid::everyone())]);
    Descriptor { control: SE_DACL_PRESENT, owner: Some(sid::unix_id(uid)), group: Some(sid::unix_id(gid)), sacl: None, dacl: Some(dacl) }
        .encode().unwrap_or_default()
}

/// The descriptor a set of `info` stores from the caller's `sd`: an owner
/// or group named but absent refuses it; a SACL or label named makes the
/// SACL present, a DACL named the DACL (an absent one is then NULL).
/// # C: O(1)
pub(crate) fn set_incoming(mut sd: Descriptor, info: u32) -> Result<Descriptor, SetRefusal> {
    if info & OWNER_SECURITY_INFORMATION != 0 && sd.owner.is_none() { return Err(SetRefusal::InvalidDescriptor); }
    if info & GROUP_SECURITY_INFORMATION != 0 && sd.group.is_none() { return Err(SetRefusal::InvalidDescriptor); }
    if info & (SACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION) != 0 { sd.control |= SE_SACL_PRESENT; }
    if info & DACL_SECURITY_INFORMATION != 0 { sd.control |= SE_DACL_PRESENT; }
    Ok(sd)
}

/// Why a set was refused before reaching the object.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum SetRefusal { InvalidDescriptor }

/// The parts a set stores on a token: a label is never set through a
/// token handle. # C: O(1)
pub(crate) const fn token_set_information(info: u32) -> u32 { info & !LABEL_SECURITY_INFORMATION }

/// A file's descriptor from its inode `mode` and owner `uid`, grouped by the
/// caller's primary group. # C: O(1)
pub(crate) fn file_descriptor(mode: u32, uid: u32, primary_group: &ntsec::Sid) -> Descriptor {
    ntsec::mode::mode_to_sd(mode, &sid::unix_id(uid), primary_group)
}

/// A file set (owner and group already admitted by `set_incoming`): a
/// DACL rewrites the permission bits, keeping set-id and sticky bits.
/// Returns the new mode when it changes. # C: O(aces * groups)
pub(crate) fn file_set(info: u32, sd: &Descriptor, mode: u32, owner: &ntsec::Sid, subject: &ntsec::Subject) -> Option<u32> {
    const SPECIAL: u32 = 0o7000;
    const PERMISSIONS: u32 = 0o777;
    if info & DACL_SECURITY_INFORMATION == 0 { return None; }
    let owner = if info & OWNER_SECURITY_INFORMATION != 0 { sd.owner.as_ref().unwrap_or(owner) } else { owner };
    let new = (mode & SPECIAL) | ntsec::mode::sd_to_mode(sd, owner, subject);
    ((mode ^ new) & PERMISSIONS != 0).then_some(new)
}

/// Header of the server request's descriptor: control, then the owner,
/// group, SACL and DACL lengths, each a 32-bit word; the parts follow in
/// that order.
const SERVER_HEADER_BYTES: usize = 20;

/// A descriptor in the server request's record. A part is absent when its
/// length is zero; a present ACL of length zero is a NULL ACL. `None` when a
/// length overruns the record or a part does not decode. # C: O(bytes)
pub(crate) fn server_descriptor(bytes: &[u8]) -> Option<Descriptor> {
    let word = |at: usize| bytes.get(at..at + 4).map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]) as usize);
    let control = (word(0)? as u16) & !SE_SELF_RELATIVE;
    let lens = [word(4)?, word(8)?, word(12)?, word(16)?];
    let mut at = SERVER_HEADER_BYTES;
    let mut parts: [&[u8]; 4] = [&[]; 4];
    for (part, len) in parts.iter_mut().zip(lens) { *part = bytes.get(at..at.checked_add(len)?)?; at += len; }
    let sid = |part: &[u8]| -> Option<Option<ntsec::Sid>> { if part.is_empty() { Some(None) } else { Some(Some(ntsec::Sid::decode(part)?.0)) } };
    let acl = |part: &[u8], bit: u16| -> Option<Option<Acl>> { if part.is_empty() || control & bit == 0 { Some(None) } else { Some(Some(Acl::decode(part)?)) } };
    Some(Descriptor { control, owner: sid(parts[0])?, group: sid(parts[1])?, sacl: acl(parts[2], SE_SACL_PRESENT)?, dacl: acl(parts[3], SE_DACL_PRESENT)? })
}

#[cfg(test)]
#[path = "tests/nt_object_security_policy.rs"]
mod tests;
