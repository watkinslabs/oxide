//! Named-object creation outcome shared by every create service: whether a
//! held name opens the existing object and which status the caller sees.
//! Ungated: the create shims are kernel-only.

use sched::nt_object::NamedObjectState;

/// `OBJ_OPENIF`: open a same-typed object already holding the name.
pub(crate) const OBJ_OPENIF: u32 = 0x0000_0080;
/// `OBJ_PERMANENT`: the name outlives its last handle.
pub(crate) const OBJ_PERMANENT: u32 = 0x0000_0010;
pub(crate) const STATUS_SUCCESS: u64 = 0;
pub(crate) const STATUS_OBJECT_NAME_EXISTS: u64 = 0x4000_0000;
pub(crate) const STATUS_OBJECT_TYPE_MISMATCH: u64 = 0xc000_0024;
pub(crate) const STATUS_OBJECT_NAME_NOT_FOUND: u64 = 0xc000_0034;
pub(crate) const STATUS_OBJECT_NAME_COLLISION: u64 = 0xc000_0035;
pub(crate) const STATUS_OBJECT_PATH_NOT_FOUND: u64 = 0xc000_003a;
pub(crate) const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
pub(crate) const STATUS_OBJECT_NAME_INVALID: u64 = 0xc000_0033;
pub(crate) const STATUS_DATATYPE_MISALIGNMENT: u64 = 0x8000_0002;
/// x64 `OBJECT_ATTRIBUTES` size, the only `Length` admitted.
pub(crate) const OBJECT_ATTRIBUTES_BYTES: u32 = 48;

/// Outcome of creating under a name: the status and whether a handle is
/// returned. An existing same-typed object is opened only under `OBJ_OPENIF`;
/// otherwise a held name is a collision. # C: O(1)
pub(crate) const fn named_create(state: NamedObjectState, attributes: u32) -> (u64, bool) {
    let openif = attributes & OBJ_OPENIF != 0;
    match state {
        NamedObjectState::Created => (STATUS_SUCCESS, true),
        NamedObjectState::Existing if openif => (STATUS_OBJECT_NAME_EXISTS, true),
        NamedObjectState::TypeMismatch if openif => (STATUS_OBJECT_TYPE_MISMATCH, false),
        NamedObjectState::Existing | NamedObjectState::TypeMismatch => (STATUS_OBJECT_NAME_COLLISION, false),
        NamedObjectState::ParentMissing => (STATUS_OBJECT_PATH_NOT_FOUND, false),
        NamedObjectState::ParentNotDirectory => (STATUS_OBJECT_TYPE_MISMATCH, false),
    }
}

/// Outcome of `NtCreateSymbolicLinkObject` under a name: `named_create`,
/// except that a link opened under `OBJ_OPENIF` reports success; and whether
/// the created link's name is permanent (`OBJ_PERMANENT`), outliving its last
/// handle as a driver's device link must. Returns (status, handle, permanent).
/// # C: O(1)
pub(crate) const fn symbolic_link_create(state: NamedObjectState, attributes: u32) -> (u64, bool, bool) {
    let (status, handle) = named_create(state, attributes);
    let status = if handle { STATUS_SUCCESS } else { status };
    let permanent = matches!(state, NamedObjectState::Created) && attributes & OBJ_PERMANENT != 0;
    (status, handle, permanent)
}

/// Flags of a created handle: `OBJ_INHERIT` in the attributes word makes it
/// inheritable, so a child created with handle inheritance receives it.
/// # C: O(1)
pub(crate) const fn handle_flags(attributes: u32) -> u32 {
    use crate::nt_duplicate_policy::{HANDLE_FLAG_INHERIT, OBJ_INHERIT};
    if attributes & OBJ_INHERIT != 0 { HANDLE_FLAG_INHERIT } else { 0 }
}

/// The `OBJECT_ATTRIBUTES` fields admission reads.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Attributes { pub length: u32, pub root: u64, pub attributes: u32,
    pub name: Option<(u64, u16)> }

/// Admit object attributes: a create may omit them, an open may not; the
/// length must be the x64 record's; a name buffer is WCHAR-aligned and its
/// length whole WCHARs; a root directory needs a name. # C: O(1)
pub(crate) fn admit_attributes(attributes: Option<Attributes>, open: bool) -> Result<(), u64> {
    let Some(a) = attributes else { return if open { Err(STATUS_INVALID_PARAMETER) } else { Ok(()) }; };
    if a.length != OBJECT_ATTRIBUTES_BYTES { return Err(STATUS_INVALID_PARAMETER); }
    match a.name {
        Some((buffer, _)) if buffer & 1 != 0 => Err(STATUS_DATATYPE_MISALIGNMENT),
        Some((_, length)) if length & 1 != 0 => Err(STATUS_OBJECT_NAME_INVALID),
        None if a.root != 0 => Err(STATUS_OBJECT_NAME_INVALID),
        _ => Ok(()),
    }
}

/// Whether the attributes name an object (a present, non-empty name). # C: O(1)
pub(crate) fn names_object(attributes: Option<Attributes>) -> bool {
    attributes.and_then(|a| a.name).is_some_and(|(_, length)| length != 0)
}

#[cfg(test)]
#[path = "tests/nt_named_create.rs"]
mod tests;
