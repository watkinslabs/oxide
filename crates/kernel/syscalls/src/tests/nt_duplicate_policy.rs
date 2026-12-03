//! `DuplicateHandle(..., bInheritHandle, options)` passes `OBJ_INHERIT` as
//! the attributes; a certificate store opened over a registry key duplicates
//! that key with inheritance requested and explicit access.

use super::*;

#[test]
fn inheritable_duplicate_is_admitted() {
    assert!(duplicate_admitted(CURRENT_PROCESS, CURRENT_PROCESS, 0x7fff_0000, 0));
    assert!(duplicate_admitted(CURRENT_PROCESS, CURRENT_PROCESS, 0x7fff_0000, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE));
    assert!(!duplicate_admitted(CURRENT_PROCESS, CURRENT_PROCESS, 0, 0), "no output slot");
    assert!(!duplicate_admitted(0x1c, CURRENT_PROCESS, 0x7fff_0000, 0), "another process");
    assert!(!duplicate_admitted(CURRENT_PROCESS, CURRENT_PROCESS, 0x7fff_0000, 0x8), "unknown option");
}

#[test]
fn inherit_attribute_and_same_attributes_choose_the_flags() {
    assert_eq!(duplicate_flags(OBJ_INHERIT, 0, 0), HANDLE_FLAG_INHERIT);
    assert_eq!(duplicate_flags(0, 0, HANDLE_FLAG_INHERIT), 0, "flags are not copied unless asked");
    assert_eq!(duplicate_flags(OBJ_INHERIT, DUPLICATE_SAME_ATTRIBUTES, 0x2), 0x2, "source flags replace the attribute");
    assert_eq!(duplicate_flags(0, DUPLICATE_SAME_ATTRIBUTES, 0x3), 0x3);
}
