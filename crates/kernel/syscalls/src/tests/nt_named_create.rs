// Named-create outcomes: a held name opens only under OBJ_OPENIF.

use super::*;

#[test]
fn a_held_name_opens_only_a_same_typed_object_under_openif() {
    assert_eq!(named_create(NamedObjectState::Created, 0), (STATUS_SUCCESS, true));
    assert_eq!(named_create(NamedObjectState::Existing, OBJ_OPENIF), (STATUS_OBJECT_NAME_EXISTS, true));
    assert_eq!(named_create(NamedObjectState::Existing, 0), (STATUS_OBJECT_NAME_COLLISION, false));
    assert_eq!(named_create(NamedObjectState::TypeMismatch, OBJ_OPENIF), (STATUS_OBJECT_TYPE_MISMATCH, false));
    assert_eq!(named_create(NamedObjectState::TypeMismatch, 0), (STATUS_OBJECT_NAME_COLLISION, false));
    // A directory missing before the last element is an absent path; a
    // non-directory there cannot hold a name.
    assert_eq!(named_create(NamedObjectState::ParentMissing, OBJ_OPENIF), (STATUS_OBJECT_PATH_NOT_FOUND, false));
    assert_eq!(named_create(NamedObjectState::ParentNotDirectory, OBJ_OPENIF), (STATUS_OBJECT_TYPE_MISMATCH, false));
}

#[test]
fn attributes_are_optional_for_create_and_checked_in_order() {
    let named = Attributes { length: OBJECT_ATTRIBUTES_BYTES, name: Some((0x1000, 8)), ..Default::default() };
    assert_eq!(admit_attributes(None, false), Ok(()));
    assert_eq!(admit_attributes(None, true), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(admit_attributes(Some(Attributes { length: 40, ..named }), false), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(admit_attributes(Some(Attributes { name: Some((0x1001, 7)), ..named }), false), Err(STATUS_DATATYPE_MISALIGNMENT));
    assert_eq!(admit_attributes(Some(Attributes { name: Some((0x1000, 7)), ..named }), false), Err(STATUS_OBJECT_NAME_INVALID));
    assert_eq!(admit_attributes(Some(Attributes { name: None, root: 4, ..named }), false), Err(STATUS_OBJECT_NAME_INVALID));
    assert_eq!(admit_attributes(Some(named), true), Ok(()));
    assert!(names_object(Some(named)));
    assert!(!names_object(Some(Attributes { name: Some((0x1000, 0)), ..named })));
    assert!(!names_object(None));
    // CreateFileMappingW and CreateEventW pass a record with no name for an
    // unnamed object; it must create one, not be refused.
    assert!(!names_object(Some(Attributes { name: None, ..named })));
}

/// The prefix setup creates its boot event `OBJ_OPENIF | OBJ_INHERIT` so the
/// service manager it starts holds the name (`31ab§3`).
#[test]
fn obj_inherit_marks_the_created_handle_inheritable() {
    use crate::nt_duplicate_policy::HANDLE_FLAG_INHERIT;
    assert_eq!(handle_flags(OBJ_OPENIF | 0x2), HANDLE_FLAG_INHERIT);
    assert_eq!(handle_flags(0x2), HANDLE_FLAG_INHERIT);
    assert_eq!(handle_flags(OBJ_OPENIF), 0);
    assert_eq!(handle_flags(0), 0);
}

/// A driver's device link (`OBJ_CASE_INSENSITIVE | OBJ_OPENIF | OBJ_PERMANENT`,
/// its handle closed at once) keeps its name; reopening an existing link under
/// `OBJ_OPENIF` succeeds and changes no permanence; a held name without it
/// collides and returns no handle.
#[test]
fn symbolic_links_created_permanent_keep_their_name() {
    const OBJ_CASE_INSENSITIVE: u32 = 0x40;
    let device_link = OBJ_CASE_INSENSITIVE | OBJ_OPENIF | OBJ_PERMANENT;
    assert_eq!(symbolic_link_create(NamedObjectState::Created, device_link), (STATUS_SUCCESS, true, true));
    assert_eq!(symbolic_link_create(NamedObjectState::Created, OBJ_CASE_INSENSITIVE), (STATUS_SUCCESS, true, false));
    assert_eq!(symbolic_link_create(NamedObjectState::Existing, device_link), (STATUS_SUCCESS, true, false));
    assert_eq!(symbolic_link_create(NamedObjectState::Existing, OBJ_PERMANENT), (STATUS_OBJECT_NAME_COLLISION, false, false));
    assert_eq!(symbolic_link_create(NamedObjectState::TypeMismatch, device_link), (STATUS_OBJECT_TYPE_MISMATCH, false, false));
    assert_eq!(symbolic_link_create(NamedObjectState::ParentMissing, device_link), (STATUS_OBJECT_PATH_NOT_FOUND, false, false));
}
