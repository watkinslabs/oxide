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

/// `DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), ...)` is how a
/// thread obtains a real handle to itself; the pseudo-handles are sources
/// with every right of their object.
#[test]
fn pseudo_handles_are_sources_with_all_access() {
    assert_eq!(source(0xffff_fffe), Source::CurrentThread);
    assert_eq!(source(0xffff_ffff), Source::CurrentProcess);
    assert_eq!(source(0x24), Source::Table);
    assert_eq!(source_access(Source::CurrentThread, 0), 0x001f_ffff);
    assert_eq!(source_access(Source::CurrentProcess, 0), 0x001f_ffff);
    assert_eq!(source_access(Source::Table, 0x0012_0089), 0x0012_0089);
}

#[test]
fn same_access_copies_and_explicit_access_cannot_exceed_the_source() {
    assert_eq!(duplicate_access(0x001f_ffff, 0, DUPLICATE_SAME_ACCESS), Ok(0x001f_ffff));
    assert_eq!(duplicate_access(0x001f_ffff, 0x0010_0000, 0), Ok(0x0010_0000));
    assert_eq!(duplicate_access(0x0010_0000, 0x0010_0040, 0), Err(0xc000_0022));
    assert_eq!(duplicate_access(0x0010_0000, 0, 0), Ok(0));
}
