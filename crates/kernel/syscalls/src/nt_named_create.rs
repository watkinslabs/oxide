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
        NamedObjectState::ParentMissing => (STATUS_OBJECT_NAME_NOT_FOUND, false),
    }
}

#[cfg(test)]
#[path = "tests/nt_named_create.rs"]
mod tests;
