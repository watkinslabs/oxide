//! `NtQueryInformationToken` records, one per information class. Ungated so
//! the length ladder and each x64 record layout are tested hosted.
//!
//! Ladder: a fixed-size class whose buffer is short fails before the handle
//! is looked at (return length = the fixed size); the classes that describe
//! the platform rather than the token answer without a handle; every other
//! class resolves the handle with `TOKEN_QUERY` first. Unknown classes are
//! `STATUS_NOT_IMPLEMENTED`.

extern crate alloc;
use alloc::{vec, vec::Vec};
use sched::nt_object::{NtToken, TokenKind};

pub(crate) const STATUS_SUCCESS: u64 = 0;
pub(crate) const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
pub(crate) const STATUS_BUFFER_TOO_SMALL: u64 = 0xc000_0023;
pub(crate) const STATUS_NOT_IMPLEMENTED: u64 = 0xc000_0002;

pub(crate) const TOKEN_USER: u32 = 1;
pub(crate) const TOKEN_GROUPS: u32 = 2;
pub(crate) const TOKEN_PRIVILEGES: u32 = 3;
pub(crate) const TOKEN_OWNER: u32 = 4;
pub(crate) const TOKEN_PRIMARY_GROUP: u32 = 5;
pub(crate) const TOKEN_DEFAULT_DACL: u32 = 6;
pub(crate) const TOKEN_SOURCE: u32 = 7;
pub(crate) const TOKEN_TYPE: u32 = 8;
pub(crate) const TOKEN_IMPERSONATION_LEVEL: u32 = 9;
pub(crate) const TOKEN_STATISTICS: u32 = 10;
pub(crate) const TOKEN_SESSION_ID: u32 = 12;
pub(crate) const TOKEN_ELEVATION_TYPE: u32 = 18;
pub(crate) const TOKEN_LINKED_TOKEN: u32 = 19;
pub(crate) const TOKEN_ELEVATION: u32 = 20;
pub(crate) const TOKEN_VIRTUALIZATION_ENABLED: u32 = 24;
pub(crate) const TOKEN_INTEGRITY_LEVEL: u32 = 25;
pub(crate) const TOKEN_UI_ACCESS: u32 = 26;
pub(crate) const TOKEN_LOGON_SID: u32 = 28;
pub(crate) const TOKEN_IS_APP_CONTAINER: u32 = 29;
pub(crate) const TOKEN_APP_CONTAINER_SID: u32 = 31;

/// `SE_GROUP_LOGON_ID`.
const SE_GROUP_LOGON_ID: u32 = 0xc000_0000;
/// `SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED`.
const SE_GROUP_INTEGRITY_BOTH: u32 = 0x60;
/// `SECURITY_MANDATORY_HIGH_RID`: the level every token reports.
const MANDATORY_HIGH_RID: u32 = 0x3000;
const MANDATORY_LABEL_AUTHORITY: u8 = 16;
/// A pointer-sized record head (`TOKEN_OWNER`, `TOKEN_DEFAULT_DACL`, ...).
const POINTER_BYTES: usize = 8;
/// `SID_AND_ATTRIBUTES` on x64.
const SID_AND_ATTRIBUTES_BYTES: usize = 16;
/// `TOKEN_STATISTICS` on x64.
pub(crate) const STATISTICS_BYTES: usize = 56;
/// `LUID_AND_ATTRIBUTES`.
const LUID_AND_ATTRIBUTES_BYTES: usize = 12;
/// `TOKEN_MANDATORY_LABEL` plus a one-sub-authority SID.
const INTEGRITY_BYTES: u32 = 28;
/// `TOKEN_APPCONTAINER_INFORMATION` plus a one-sub-authority SID.
const APP_CONTAINER_SID_BYTES: u32 = 20;
/// Expiration time reported for every token: never.
const NEVER_EXPIRES: u64 = 0x7fff_ffff_ffff_ffff;

/// Fixed record size of `class`; zero for variable-length and unknown
/// classes. # C: O(1)
pub(crate) const fn fixed_length(class: u32) -> u32 {
    match class {
        TOKEN_SOURCE => 16,
        TOKEN_TYPE | TOKEN_IMPERSONATION_LEVEL | TOKEN_SESSION_ID | TOKEN_ELEVATION_TYPE | TOKEN_ELEVATION
            | TOKEN_VIRTUALIZATION_ENABLED | TOKEN_UI_ACCESS | TOKEN_IS_APP_CONTAINER => 4,
        TOKEN_STATISTICS => STATISTICS_BYTES as u32,
        TOKEN_LINKED_TOKEN => 8,
        TOKEN_INTEGRITY_LEVEL => INTEGRITY_BYTES,
        TOKEN_APP_CONTAINER_SID => APP_CONTAINER_SID_BYTES,
        _ => 0,
    }
}

/// Whether the class reads the token (and so needs the handle). # C: O(1)
pub(crate) const fn reads_token(class: u32) -> bool {
    !matches!(class, TOKEN_VIRTUALIZATION_ENABLED | TOKEN_INTEGRITY_LEVEL | TOKEN_UI_ACCESS | TOKEN_APP_CONTAINER_SID | TOKEN_IS_APP_CONTAINER)
}

/// Whether the class is answered at all. # C: O(1)
pub(crate) const fn known(class: u32) -> bool {
    matches!(class, TOKEN_USER | TOKEN_GROUPS | TOKEN_PRIVILEGES | TOKEN_OWNER | TOKEN_PRIMARY_GROUP | TOKEN_DEFAULT_DACL
        | TOKEN_TYPE | TOKEN_IMPERSONATION_LEVEL | TOKEN_STATISTICS | TOKEN_SESSION_ID | TOKEN_ELEVATION_TYPE
        | TOKEN_LINKED_TOKEN | TOKEN_ELEVATION | TOKEN_VIRTUALIZATION_ENABLED | TOKEN_INTEGRITY_LEVEL | TOKEN_UI_ACCESS
        | TOKEN_LOGON_SID | TOKEN_IS_APP_CONTAINER | TOKEN_APP_CONTAINER_SID)
}

/// One answer: the bytes to copy out (only on success), the return length
/// the caller is told, and the status.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Answer { pub bytes: Vec<u8>, pub required: u32, pub status: u64 }

impl Answer {
    fn ok(bytes: Vec<u8>) -> Self { let required = bytes.len() as u32; Self { bytes, required, status: STATUS_SUCCESS } }
    /// A variable record: success when it fits `length`, otherwise only the
    /// size it needs. # C: O(1)
    fn sized(bytes: Vec<u8>, length: u32) -> Self {
        let required = bytes.len() as u32;
        if required > length { return Self { bytes: Vec::new(), required, status: STATUS_BUFFER_TOO_SMALL }; }
        Self { bytes, required, status: STATUS_SUCCESS }
    }
}

/// A pointer head followed by the SID it points at, placed at `base`. # C: O(sid)
fn pointed_sid(base: u64, head: usize, sid: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; head + sid.len()];
    bytes[..POINTER_BYTES].copy_from_slice(&base.wrapping_add(head as u64).to_ne_bytes());
    bytes[head..].copy_from_slice(sid);
    bytes
}

/// Actual encoded length of a fixed SID slot. # C: O(1)
fn sid_bytes(slot: &[u8]) -> &[u8] {
    let len = ntsec::sid::HEADER_BYTES + 4 * slot.get(1).copied().unwrap_or(0) as usize;
    &slot[..len.min(slot.len())]
}

/// `TOKEN_GROUPS` with SIDs packed after the array, at `base`. # C: O(groups)
pub(crate) fn groups_record(groups: &[sched::nt_object::NtTokenGroup], base: u64, mask: u32) -> Vec<u8> {
    let groups: Vec<_> = groups.iter().copied().filter(|group| mask == 0 || group.attributes & mask != 0).collect();
    let mut sid_at = POINTER_BYTES + groups.len() * SID_AND_ATTRIBUTES_BYTES;
    let total = sid_at + groups.iter().map(|group| sid_bytes(&group.sid).len()).sum::<usize>();
    let mut bytes = vec![0u8; total];
    bytes[..4].copy_from_slice(&(groups.len() as u32).to_ne_bytes());
    for (index, group) in groups.iter().enumerate() {
        let entry = POINTER_BYTES + index * SID_AND_ATTRIBUTES_BYTES;
        let sid = sid_bytes(&group.sid);
        bytes[entry..entry + 8].copy_from_slice(&base.wrapping_add(sid_at as u64).to_ne_bytes());
        bytes[entry + 8..entry + 12].copy_from_slice(&group.attributes.to_ne_bytes());
        bytes[sid_at..sid_at + sid.len()].copy_from_slice(sid);
        sid_at += sid.len();
    }
    bytes
}

/// `TOKEN_PRIVILEGES`. # C: O(privileges)
pub(crate) fn privileges_record(privileges: &[sched::nt_object::NtTokenPrivilege]) -> Vec<u8> {
    let mut bytes = vec![0u8; 4 + privileges.len() * LUID_AND_ATTRIBUTES_BYTES];
    bytes[..4].copy_from_slice(&(privileges.len() as u32).to_ne_bytes());
    for (index, privilege) in privileges.iter().enumerate() {
        let entry = 4 + index * LUID_AND_ATTRIBUTES_BYTES;
        bytes[entry..entry + 8].copy_from_slice(&privilege.luid.to_ne_bytes());
        bytes[entry + 8..entry + 12].copy_from_slice(&privilege.attributes.to_ne_bytes());
    }
    bytes
}

fn word(value: u32) -> Vec<u8> { value.to_ne_bytes().to_vec() }

/// `TOKEN_STATISTICS`. # C: O(groups + privileges)
fn statistics(token: &NtToken) -> Vec<u8> {
    let mut bytes = vec![0u8; STATISTICS_BYTES];
    bytes[0..8].copy_from_slice(&token.token_id().to_ne_bytes());
    bytes[16..24].copy_from_slice(&NEVER_EXPIRES.to_ne_bytes());
    bytes[24..28].copy_from_slice(&token.kind().token_type().to_ne_bytes());
    bytes[28..32].copy_from_slice(&token.kind().level().to_ne_bytes());
    bytes[40..44].copy_from_slice(&(token.groups().len() as u32).to_ne_bytes());
    bytes[44..48].copy_from_slice(&(token.privileges().len() as u32).to_ne_bytes());
    bytes[48..56].copy_from_slice(&token.modified_id().to_ne_bytes());
    bytes
}

/// `TOKEN_MANDATORY_LABEL` naming the high level, at `base`. # C: O(1)
fn integrity_level(base: u64) -> Vec<u8> {
    let mut bytes = vec![0u8; INTEGRITY_BYTES as usize];
    bytes[..8].copy_from_slice(&base.wrapping_add(16).to_ne_bytes());
    bytes[8..12].copy_from_slice(&SE_GROUP_INTEGRITY_BOTH.to_ne_bytes());
    bytes[16] = ntsec::sid::REVISION;
    bytes[17] = 1;
    bytes[23] = MANDATORY_LABEL_AUTHORITY;
    bytes[24..28].copy_from_slice(&MANDATORY_HIGH_RID.to_le_bytes());
    bytes
}

/// The record for `class` once its fixed length was admitted; `token` is
/// `None` only for classes that do not read it. `base` is the caller's
/// buffer address the record's internal pointers are relative to.
/// # C: O(groups + privileges)
pub(crate) fn answer(token: Option<&NtToken>, class: u32, base: u64, length: u32) -> Answer {
    let Some(token) = token.filter(|_| reads_token(class)) else {
        return match class {
            TOKEN_VIRTUALIZATION_ENABLED | TOKEN_IS_APP_CONTAINER => Answer::ok(word(0)),
            TOKEN_UI_ACCESS => Answer::ok(word(1)),
            TOKEN_INTEGRITY_LEVEL => Answer::ok(integrity_level(base)),
            TOKEN_APP_CONTAINER_SID => Answer::ok(vec![0u8; APP_CONTAINER_SID_BYTES as usize]),
            _ => Answer { bytes: Vec::new(), required: 0, status: STATUS_NOT_IMPLEMENTED },
        };
    };
    match class {
        TOKEN_USER => {
            let mut bytes = pointed_sid(base, SID_AND_ATTRIBUTES_BYTES, sid_bytes(&token.user_sid()));
            bytes[8..12].copy_from_slice(&0u32.to_ne_bytes());
            Answer::sized(bytes, length)
        }
        TOKEN_GROUPS => Answer::sized(groups_record(&token.groups(), base, 0), length),
        TOKEN_LOGON_SID => Answer::sized(groups_record(&token.groups(), base, SE_GROUP_LOGON_ID), length),
        TOKEN_PRIVILEGES => Answer::sized(privileges_record(&token.privileges()), length),
        TOKEN_OWNER => Answer::sized(pointed_sid(base, POINTER_BYTES, token.owner_sid()), length),
        TOKEN_PRIMARY_GROUP => Answer::sized(pointed_sid(base, POINTER_BYTES, token.primary_group_sid()), length),
        TOKEN_DEFAULT_DACL => match token.default_dacl() {
            Some(acl) => Answer::sized(pointed_sid(base, POINTER_BYTES, &acl), length),
            None => Answer::sized(vec![0u8; POINTER_BYTES], length),
        },
        TOKEN_TYPE => Answer::ok(word(token.kind().token_type())),
        TOKEN_IMPERSONATION_LEVEL => match token.kind() {
            TokenKind::Impersonation(level) => Answer::ok(word(level)),
            TokenKind::Primary => Answer { bytes: Vec::new(), required: 4, status: STATUS_INVALID_PARAMETER },
        },
        TOKEN_STATISTICS => Answer::ok(statistics(token)),
        TOKEN_SESSION_ID => Answer::ok(word(token.session_id())),
        TOKEN_ELEVATION_TYPE => Answer::ok(word(token.elevation())),
        TOKEN_ELEVATION => Answer::ok(word(token.is_elevated() as u32)),
        // A default-elevation token has no linked token: the handle is null.
        TOKEN_LINKED_TOKEN => Answer::ok(vec![0u8; 8]),
        _ => Answer { bytes: Vec::new(), required: 0, status: STATUS_NOT_IMPLEMENTED },
    }
}

#[cfg(test)]
#[path = "nt_token_query/tests.rs"]
mod tests;
