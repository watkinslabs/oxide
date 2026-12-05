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

/// Join a decoded name to its root (a path, or a directory object with no
/// name) and follow links in every element (all but the last under
/// `OBJ_OPENLINK`) under the attributes' case rule. # C: O(depth × N_namespace)
pub(crate) fn resolve_joined(root: Option<sched::nt_object::NsName>, name: &str, attributes: u32) -> Result<sched::nt_object::NsName, u64> {
    use sched::nt_object::NsName;
    let joined = match root {
        None => NsName::Absolute(crate::nt_directory_abi::join_path(None, name)?),
        Some(NsName::Absolute(root)) => NsName::Absolute(crate::nt_directory_abi::join_path(Some(&root), name)?),
        // The same element rules as below a named root: joined below `\`.
        Some(NsName::Below(dir, _)) => NsName::Below(dir, crate::nt_directory_abi::join_path(Some("\\"), name)?[1..].into()),
    };
    sched::nt_object::resolve_name(joined, case_insensitive(attributes), attributes & OBJ_OPENLINK != 0).map_err(link_status)
}

/// Which of the caller's tokens a security decision reads.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Acting {
    /// The process token: a new descriptor's defaults come from it.
    Process,
    /// The thread's token while it impersonates, else the process's: an
    /// open is checked against it.
    Effective,
}

/// The security a create or open carries: the descriptor the caller named
/// for a new object, and the caller's identity as each decision reads it.
pub(crate) struct Security<'a> { pub sd: Option<&'a ntsec::Descriptor>, pub subject: &'a dyn Fn(Acting) -> ntsec::Subject }

impl Security<'_> {
    /// Rights an open of `object` with `desired` records (`nt_access::checked_access`). # C: O(aces * groups)
    pub(crate) fn open(&self, object: &NtObject, desired: u32) -> Result<u32, u64> {
        let sd = object.security().and_then(|cell| cell.get());
        crate::nt_access::checked_access(crate::nt_access::for_type(object.kind()), desired, sd.as_deref(), &|| (self.subject)(Acting::Effective))
    }
}

/// All descriptor parts a new object's descriptor takes from its creator's.
pub(crate) const ALL_PARTS: u32 = ntsec::descriptor::OWNER_SECURITY_INFORMATION | ntsec::descriptor::GROUP_SECURITY_INFORMATION
    | ntsec::descriptor::DACL_SECURITY_INFORMATION | ntsec::descriptor::SACL_SECURITY_INFORMATION;

/// Create under a resolved name (or none): place `object`, read the outcome
/// with `outcome`, install a handle with `access` and the flags `attributes`
/// ask for, and make a newly created name permanent under `OBJ_PERMANENT`.
/// `desired` is the caller's request: a new object's handle records it
/// mapped (`nt_access::handle_access`, nothing refused). A new object stores the creator's descriptor (defaults from the process
/// token); an existing one opened under `OBJ_OPENIF` is access-checked as
/// an open. A refused name returns no handle; a failed install leaves no
/// name. Returns the handle and the success status. # C: O(depth × N_namespace + N_handles)
pub(crate) fn create_in(table: &NtHandleTable, path: Option<&sched::nt_object::NsName>, attributes: u32, object: Arc<NtObject>, desired: u32,
                        outcome: fn(NamedObjectState, u32) -> (u64, bool), security: &Security<'_>) -> Result<(NtHandle, u64), u64> {
    let access = crate::nt_access::handle_access(crate::nt_access::for_type(object.kind()), desired);
    if let (Some(sd), Some(cell)) = (security.sd, object.security()) { cell.store(sd, ALL_PARTS, Some(&(security.subject)(Acting::Process))); }
    let (object, status, created, access) = match path {
        Some(path) => {
            let (object, state) = sched::nt_object::publish_name(path, object, case_insensitive(attributes));
            let (status, handle) = outcome(state, attributes);
            if !handle { return Err(status); }
            let created = state == NamedObjectState::Created;
            let access = if created { access } else { security.open(&object, desired)? };
            (object, status, created, access)
        }
        None => (object, STATUS_SUCCESS, false, access),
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
/// directory before it, a type other than `kind`, then the rights the
/// object's descriptor grants (`Security::open`).
/// # C: O(depth × N_namespace + N_handles)
pub(crate) fn open_in(table: &NtHandleTable, path: &sched::nt_object::NsName, attributes: u32, kind: NtObjectType, desired: u32, security: &Security<'_>) -> Result<NtHandle, u64> {
    let object = sched::nt_object::lookup_name(path, case_insensitive(attributes)).map_err(|error| match error {
        sched::nt_object::NameLookupError::NameNotFound => STATUS_OBJECT_NAME_NOT_FOUND,
        sched::nt_object::NameLookupError::PathNotFound => STATUS_OBJECT_PATH_NOT_FOUND,
    })?;
    if object.kind() != kind { return Err(STATUS_OBJECT_TYPE_MISMATCH); }
    let access = security.open(&object, desired)?;
    let handle = table.insert(object, access).ok_or(STATUS_NO_MEMORY)?;
    let _ = table.set_flags(handle, handle_flags(attributes));
    Ok(handle)
}

/// The `OBJECT_ATTRIBUTES` fields admission reads.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Attributes { pub length: u32, pub root: u64, pub attributes: u32,
    pub name: Option<(u64, u16)>, pub sd: u64 }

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
