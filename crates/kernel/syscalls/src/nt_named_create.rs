//! Named-object creation outcome shared by every create service: whether a
//! held name opens the existing object and which status the caller sees.
//! Ungated: the create shims are kernel-only.

use alloc::sync::Arc;
use sched::nt_object::{NamedObjectState, NtHandle, NtHandleTable, NtObject, NtObjectType};

/// `OBJ_OPENIF`: open a same-typed object already holding the name.
pub(crate) const OBJ_OPENIF: u32 = 0x0000_0080;
/// `OBJ_PERMANENT`: the name outlives its last handle.
pub(crate) const OBJ_PERMANENT: u32 = 0x0000_0010;
/// `OBJ_CASE_INSENSITIVE`: names compare ignoring case.
pub(crate) const OBJ_CASE_INSENSITIVE: u32 = sched::nt_object::OBJ_CASE_INSENSITIVE;
/// `OBJ_OPENLINK`: a symbolic link named by the last element is not followed.
pub(crate) const OBJ_OPENLINK: u32 = 0x0000_0100;
pub(crate) const STATUS_SUCCESS: u64 = 0;
pub(crate) const STATUS_NO_MEMORY: u64 = 0xc000_0017;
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

/// Whether the attributes word asks names to compare ignoring case. # C: O(1)
pub(crate) const fn case_insensitive(attributes: u32) -> bool { attributes & OBJ_CASE_INSENSITIVE != 0 }

/// Status of a failed link walk: an empty element is an invalid name; a walk
/// past the substitution bound, a cycle included, an invalid parameter. # C: O(1)
pub(crate) const fn link_status(error: sched::nt_object::SymbolicLinkResolutionError) -> u64 {
    match error {
        sched::nt_object::SymbolicLinkResolutionError::InvalidPath => STATUS_OBJECT_NAME_INVALID,
        sched::nt_object::SymbolicLinkResolutionError::Depth => STATUS_INVALID_PARAMETER,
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

/// Join a decoded name to its root directory's path and follow links in
/// every element (all but the last under `OBJ_OPENLINK`) under the
/// attributes' case rule. # C: O(depth × N_namespace)
pub(crate) fn resolve_joined(root: Option<&str>, name: &str, attributes: u32) -> Result<alloc::string::String, u64> {
    let path = crate::nt_directory_abi::join_path(root, name)?;
    let insensitive = case_insensitive(attributes);
    let resolved = if attributes & OBJ_OPENLINK != 0 { sched::nt_object::resolve_parent_symbolic_links_as(&path, insensitive) }
        else { sched::nt_object::resolve_symbolic_links_as(&path, insensitive) };
    resolved.map_err(link_status)
}

/// Create under a resolved name (or none): place `object`, read the outcome
/// with `outcome`, install a handle with `access` and the flags `attributes`
/// ask for, and make a newly created name permanent under `OBJ_PERMANENT`.
/// A refused name returns no handle; a failed install leaves no name.
/// Returns the handle and the success status. # C: O(depth × N_namespace + N_handles)
pub(crate) fn create_in(table: &NtHandleTable, path: Option<&str>, attributes: u32, object: Arc<NtObject>, access: u32,
                        outcome: fn(NamedObjectState, u32) -> (u64, bool)) -> Result<(NtHandle, u64), u64> {
    let (object, status, created) = match path {
        Some(path) => {
            let (object, state) = sched::nt_object::publish_as(path, object, case_insensitive(attributes));
            let (status, handle) = outcome(state, attributes);
            if !handle { return Err(status); }
            (object, status, state == NamedObjectState::Created)
        }
        None => (object, STATUS_SUCCESS, false),
    };
    let Some(handle) = table.insert(Arc::clone(&object), access) else {
        if created { sched::nt_object::unlink(&object); }
        return Err(STATUS_NO_MEMORY);
    };
    let _ = table.set_flags(handle, handle_flags(attributes));
    if created && attributes & OBJ_PERMANENT != 0 { sched::nt_object::make_permanent(&object); }
    Ok((handle, status))
}

/// Open the object at a resolved name: an absent last element, an absent
/// directory before it, a type other than `kind`, then no right at all.
/// # C: O(depth × N_namespace + N_handles)
pub(crate) fn open_in(table: &NtHandleTable, path: &str, attributes: u32, kind: NtObjectType, desired: u32) -> Result<NtHandle, u64> {
    let object = sched::nt_object::lookup_as(path, case_insensitive(attributes)).map_err(|error| match error {
        sched::nt_object::NameLookupError::NameNotFound => STATUS_OBJECT_NAME_NOT_FOUND,
        sched::nt_object::NameLookupError::PathNotFound => STATUS_OBJECT_PATH_NOT_FOUND,
    })?;
    if object.kind() != kind { return Err(STATUS_OBJECT_TYPE_MISMATCH); }
    let access = crate::nt_access::open_access(crate::nt_access::for_type(kind), desired)?;
    let handle = table.insert(object, access).ok_or(STATUS_NO_MEMORY)?;
    let _ = table.set_flags(handle, handle_flags(attributes));
    Ok(handle)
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
