//! Generic-right mapping and the access check a descriptor answers.

use crate::{acl::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, INHERIT_ONLY_ACE}, descriptor::Descriptor, subject::{self, Subject}};

/// Standard and special access rights.
pub const DELETE: u32 = 0x0001_0000;
pub const READ_CONTROL: u32 = 0x0002_0000;
pub const WRITE_DAC: u32 = 0x0004_0000;
pub const WRITE_OWNER: u32 = 0x0008_0000;
pub const SYNCHRONIZE: u32 = 0x0010_0000;
pub const STANDARD_RIGHTS_REQUIRED: u32 = DELETE | READ_CONTROL | WRITE_DAC | WRITE_OWNER;
pub const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
pub const GENERIC_ALL: u32 = subject::GENERIC_ALL;
pub const GENERIC_EXECUTE: u32 = 0x2000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const GENERIC_READ: u32 = 0x8000_0000;

/// Registry key rights.
pub const KEY_QUERY_VALUE: u32 = 0x0001;
pub const KEY_SET_VALUE: u32 = 0x0002;
pub const KEY_CREATE_SUB_KEY: u32 = 0x0004;
pub const KEY_ENUMERATE_SUB_KEYS: u32 = 0x0008;
pub const KEY_NOTIFY: u32 = 0x0010;
pub const KEY_CREATE_LINK: u32 = 0x0020;
pub const KEY_WOW64_64KEY: u32 = 0x0100;
pub const KEY_WOW64_32KEY: u32 = 0x0200;
pub const KEY_READ: u32 = READ_CONTROL | KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS | KEY_NOTIFY;
pub const KEY_WRITE: u32 = READ_CONTROL | KEY_SET_VALUE | KEY_CREATE_SUB_KEY;
pub const KEY_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_ENUMERATE_SUB_KEYS | KEY_NOTIFY | KEY_CREATE_LINK;

/// One object type's `GENERIC_MAPPING`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Mapping { pub read: u32, pub write: u32, pub execute: u32, pub all: u32 }

/// The key type's mapping, as the object manager publishes it.
pub const KEY: Mapping = Mapping {
    read: READ_CONTROL | KEY_NOTIFY | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE,
    write: READ_CONTROL | KEY_CREATE_SUB_KEY | KEY_SET_VALUE,
    execute: READ_CONTROL | KEY_CREATE_LINK | KEY_NOTIFY | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE,
    all: KEY_ALL_ACCESS,
};

impl Mapping {
    /// Replace each generic right by its specific rights (`RtlMapGenericMask`).
    /// # C: O(1)
    pub const fn map(&self, mask: u32) -> u32 {
        let mut out = mask & !(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL);
        if mask & GENERIC_READ != 0 { out |= self.read; }
        if mask & GENERIC_WRITE != 0 { out |= self.write; }
        if mask & GENERIC_EXECUTE != 0 { out |= self.execute; }
        if mask & GENERIC_ALL != 0 { out |= self.all; }
        out
    }
}

/// Why an access check refused.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Denied { AccessDenied, PrivilegeNotHeld, InvalidDescriptor }

/// A check refused as a call, before any right was weighed.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The desired access still carries a generic right.
    GenericNotMapped,
    /// The descriptor names no owner or no group.
    InvalidDescriptor,
}

/// Outcome of a check the call admitted: the rights granted (zero when
/// refused), the access status, and the privilege the check used.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Checked { pub granted: u32, pub status: Result<(), Denied>, pub privilege: Option<(u64, u32)> }

/// `SE_PRIVILEGE_USED_FOR_ACCESS`.
pub const SE_PRIVILEGE_USED_FOR_ACCESS: u32 = 0x8000_0000;

/// The access check of a token against `sd` for already-mapped `desired`
/// rights. Ladder: a generic right refuses the call; a descriptor without
/// owner or group refuses it; a missing or NULL DACL grants `desired`
/// (`MAXIMUM_ALLOWED`: the mapping's every right); `ACCESS_SYSTEM_SECURITY`
/// needs the security privilege (refused with `PrivilegeNotHeld`) and is
/// granted alone when it is all that was asked; the owner holds the standard
/// rights and `SYNCHRONIZE`; then the DACL in order, inherit-only entries
/// skipped. Without `MAXIMUM_ALLOWED` an applicable deny entry naming any
/// asked right ends the walk, and a right is granted only when every asked
/// right is; with it, every applicable allow adds and every deny removes.
/// # C: O(aces * groups)
pub fn token_access_check(sd: &Descriptor, subject: &Subject, desired: u32, mapping: &Mapping) -> Result<Checked, Refusal> {
    if desired & (GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL) != 0 { return Err(Refusal::GenericNotMapped); }
    let (Some(owner), Some(_)) = (&sd.owner, &sd.group) else { return Err(Refusal::InvalidDescriptor) };
    let maximum = desired & MAXIMUM_ALLOWED != 0;
    let granted = |granted: u32| Ok(Checked { granted, status: Ok(()), privilege: None });
    let dacl = match &sd.dacl { Some(dacl) if sd.dacl_present() => dacl, _ => return granted(if maximum { mapping.all } else { desired }) };
    let mut current = 0;
    let mut privilege = None;
    if desired & ACCESS_SYSTEM_SECURITY != 0 {
        if !subject.has_privilege(subject::SE_SECURITY_PRIVILEGE) {
            return Ok(Checked { granted: 0, status: Err(Denied::PrivilegeNotHeld), privilege: None });
        }
        privilege = Some((subject::SE_SECURITY_PRIVILEGE, subject::SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_USED_FOR_ACCESS));
        current |= ACCESS_SYSTEM_SECURITY;
        if desired == current { return Ok(Checked { granted: current, status: Ok(()), privilege }); }
    }
    if subject.holds(owner, false) {
        current |= STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE;
        if desired == current { return Ok(Checked { granted: current, status: Ok(()), privilege }); }
    }
    let mut denied = 0;
    for ace in dacl.aces.iter().filter(|ace| ace.flags & INHERIT_ONLY_ACE == 0) {
        let mask = mapping.map(ace.mask);
        match ace.kind {
            ACCESS_DENIED_ACE_TYPE if subject.holds(&ace.sid, true) => {
                if maximum { denied |= mask; } else {
                    denied |= mask & !current;
                    if desired & mask != 0 { break; }
                }
            }
            ACCESS_ALLOWED_ACE_TYPE if subject.holds(&ace.sid, false) => current |= if maximum { mask } else { mask & !denied },
            _ => {}
        }
    }
    let rights = if maximum { current & !denied } else if current & desired == desired { current & desired } else { 0 };
    Ok(Checked { granted: rights, status: if rights != 0 { Ok(()) } else { Err(Denied::AccessDenied) }, privilege })
}

/// Grant `desired` on an object carrying `sd` when a handle is opened:
/// generic rights are mapped through `mapping` first, then the token access
/// check decides. `MAXIMUM_ALLOWED` grants every right the descriptor
/// allows. # C: O(aces * groups)
pub fn access_check(sd: &Descriptor, subject: &Subject, desired: u32, mapping: &Mapping) -> Result<u32, Denied> {
    match token_access_check(sd, subject, mapping.map(desired), mapping) {
        Ok(Checked { granted, status: Ok(()), .. }) => Ok(granted),
        Ok(Checked { status: Err(denied), .. }) => Err(denied),
        Err(Refusal::InvalidDescriptor) => Err(Denied::InvalidDescriptor),
        Err(Refusal::GenericNotMapped) => Err(Denied::AccessDenied),
    }
}

/// Rights an open records on an object that may carry no descriptor: none
/// grants what is asked (`MAXIMUM_ALLOWED`: the mapping's every right); one
/// is checked (`access_check`). # C: O(aces * groups)
pub fn object_access(sd: Option<&Descriptor>, subject: &Subject, desired: u32, mapping: &Mapping) -> Result<u32, Denied> {
    match sd {
        None if desired & MAXIMUM_ALLOWED != 0 => Ok(mapping.all),
        None => Ok(mapping.map(desired)),
        Some(sd) => access_check(sd, subject, desired, mapping),
    }
}

/// Handle rights reading the descriptor parts `info` names needs
/// (`NtQuerySecurityObject`): always `READ_CONTROL`, and the SACL
/// `ACCESS_SYSTEM_SECURITY` too. # C: O(1)
pub const fn query_rights(info: u32) -> u32 { READ_CONTROL | part_rights(info, 0, 0) }

/// Handle rights replacing the parts `info` names needs
/// (`NtSetSecurityObject`): owner, group and label need `WRITE_OWNER`, the
/// DACL `WRITE_DAC`, the SACL `ACCESS_SYSTEM_SECURITY`. # C: O(1)
pub const fn set_rights(info: u32) -> u32 { part_rights(info, WRITE_OWNER, WRITE_DAC) }

const fn part_rights(info: u32, owner: u32, dacl: u32) -> u32 {
    use crate::descriptor::{DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, SACL_SECURITY_INFORMATION};
    let mut needed = 0;
    if info & (OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION) != 0 { needed |= owner; }
    if info & DACL_SECURITY_INFORMATION != 0 { needed |= dacl; }
    if info & SACL_SECURITY_INFORMATION != 0 { needed |= ACCESS_SYSTEM_SECURITY; }
    needed
}
