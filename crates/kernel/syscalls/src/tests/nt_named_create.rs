// Named-create outcomes: a held name opens only under OBJ_OPENIF.

use super::*;

#[test]
fn a_held_name_opens_only_a_same_typed_object_under_openif() {
    assert_eq!(named_create(NamedObjectState::Created, 0), (STATUS_SUCCESS, true));
    assert_eq!(named_create(NamedObjectState::Existing, OBJ_OPENIF), (STATUS_OBJECT_NAME_EXISTS, true));
    assert_eq!(named_create(NamedObjectState::Existing, 0), (STATUS_OBJECT_NAME_COLLISION, false));
    assert_eq!(named_create(NamedObjectState::TypeMismatch, OBJ_OPENIF), (STATUS_OBJECT_TYPE_MISMATCH, false));
    assert_eq!(named_create(NamedObjectState::TypeMismatch, 0), (STATUS_OBJECT_NAME_COLLISION, false));
    assert_eq!(named_create(NamedObjectState::ParentMissing, OBJ_OPENIF), (STATUS_OBJECT_NAME_NOT_FOUND, false));
}
