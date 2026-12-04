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

/// Grant `desired` (generic rights mapped through `mapping`) on an object
/// carrying `sd`, or refuse. `MAXIMUM_ALLOWED` grants every right the
/// descriptor allows and refuses only when none is. Order of decisions:
/// system-security privilege; take-ownership privilege; NULL DACL grants
/// all; the owner holds READ_CONTROL and WRITE_DAC; ACEs then apply in
/// order, a deny ACE removing rights not yet granted and an allow ACE adding
/// rights not yet denied; inherit-only ACEs are skipped. # C: O(aces * groups)
pub fn access_check(sd: &Descriptor, subject: &Subject, desired: u32, mapping: &Mapping) -> Result<u32, Denied> {
    let maximum = desired & MAXIMUM_ALLOWED != 0;
    let wanted = mapping.map(desired & !MAXIMUM_ALLOWED);
    let (Some(owner), Some(_)) = (&sd.owner, &sd.group) else { return Err(Denied::InvalidDescriptor) };
    let mut granted = 0;
    if wanted & ACCESS_SYSTEM_SECURITY != 0 {
        if !subject.has_privilege(subject::SE_SECURITY_PRIVILEGE) { return Err(Denied::PrivilegeNotHeld); }
        granted |= ACCESS_SYSTEM_SECURITY;
    }
    if subject.has_privilege(subject::SE_TAKE_OWNERSHIP_PRIVILEGE) && (maximum || wanted & WRITE_OWNER != 0) { granted |= WRITE_OWNER; }
    let dacl = match &sd.dacl { Some(dacl) if sd.dacl_present() => dacl, _ => return Ok(if maximum { mapping.all | granted | wanted } else { wanted }) };
    if subject.holds(owner, false) { granted |= READ_CONTROL | WRITE_DAC; }
    let mut denied = 0;
    for ace in dacl.aces.iter().filter(|ace| ace.flags & INHERIT_ONLY_ACE == 0) {
        let mask = mapping.map(ace.mask);
        match ace.kind {
            ACCESS_DENIED_ACE_TYPE if subject.holds(&ace.sid, true) => denied |= mask & !granted,
            ACCESS_ALLOWED_ACE_TYPE if subject.holds(&ace.sid, false) => granted |= mask & !denied,
            _ => {}
        }
        if !maximum && granted & wanted == wanted { break; }
    }
    if granted & wanted != wanted { return Err(Denied::AccessDenied); }
    if maximum { if granted == 0 { Err(Denied::AccessDenied) } else { Ok(granted) } } else { Ok(wanted) }
}

/// Handle rights reading the descriptor parts `info` names needs
/// (`NtQuerySecurityObject`): the SACL needs `ACCESS_SYSTEM_SECURITY`, every
/// other part `READ_CONTROL`. # C: O(1)
pub const fn query_rights(info: u32) -> u32 { part_rights(info, READ_CONTROL, READ_CONTROL) }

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
