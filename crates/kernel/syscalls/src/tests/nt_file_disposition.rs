//! Disposition, rename and link admission against the reference rules.

use super::*;

#[test]
fn a_delete_disposition_refuses_mapped_read_only_full_and_special_files() {
    let writable = Kind::Regular { writable: true };
    assert_eq!(disposition_status(0, true, Kind::Special), None, "clearing the disposition is never refused");
    assert_eq!(disposition_status(1, true, writable), Some(STATUS_CANNOT_DELETE), "a mapped file");
    assert_eq!(disposition_status(1, false, Kind::Regular { writable: false }), Some(STATUS_CANNOT_DELETE), "a read-only file");
    assert_eq!(disposition_status(1 | 0x10, false, Kind::Regular { writable: false }), None, "unless the read-only attribute is ignored");
    assert_eq!(disposition_status(1, false, Kind::Directory { empty: false }), Some(STATUS_DIRECTORY_NOT_EMPTY));
    assert_eq!(disposition_status(1, false, Kind::Directory { empty: true }), None);
    assert_eq!(disposition_status(1, false, Kind::Special), Some(STATUS_INVALID_PARAMETER));
    assert_eq!(disposition_status(1, false, writable), None);
}

#[test]
fn record_flags_read_the_boolean_or_the_flag_word() {
    assert_eq!(record_flags(FILE_DISPOSITION_INFORMATION, 0x100), 0, "only the BOOLEAN byte counts");
    assert_eq!(record_flags(FILE_RENAME_INFORMATION, 0x2), REPLACE_IF_EXISTS);
    assert_eq!(record_flags(FILE_RENAME_INFORMATION_EX, 0x41), 0x41);
    assert_eq!(minimum_length(FILE_DISPOSITION_INFORMATION), 1);
    assert_eq!(minimum_length(FILE_DISPOSITION_INFORMATION_EX), 4);
    assert_eq!(minimum_length(FILE_LINK_INFORMATION_EX), 24);
    assert!(answers(72) && answers(64) && answers(11) && !answers(14));
}

fn held(open: bool, writable: bool) -> Option<Target> { Some(Target { same_file: false, regular: true, writable, open }) }

#[test]
fn replacing_a_name_follows_the_replace_rules() {
    assert_eq!(name_step(false, 0, false, None), NameStep::Proceed { remove_target: false });
    assert_eq!(name_step(false, 0, false, held(false, true)), NameStep::Done(STATUS_OBJECT_NAME_COLLISION));
    assert_eq!(name_step(false, REPLACE_IF_EXISTS, false, held(true, true)), NameStep::Done(STATUS_ACCESS_DENIED), "an open target");
    assert_eq!(name_step(false, REPLACE_IF_EXISTS, false, held(false, false)), NameStep::Done(STATUS_ACCESS_DENIED), "a read-only target");
    assert_eq!(name_step(false, REPLACE_IF_EXISTS | IGNORE_READONLY_ATTRIBUTE, false, held(false, false)), NameStep::Proceed { remove_target: false });
    let directory = Some(Target { same_file: false, regular: false, writable: true, open: false });
    assert_eq!(name_step(false, REPLACE_IF_EXISTS, false, directory), NameStep::Done(STATUS_ACCESS_DENIED), "a directory is never replaced");
    assert_eq!(name_step(false, REPLACE_IF_EXISTS, true, held(false, true)), NameStep::Proceed { remove_target: true }, "a directory source removes the file first");
}

#[test]
fn a_link_refuses_a_directory_and_its_own_name_without_replace() {
    assert_eq!(name_step(true, 0, true, None), NameStep::Done(STATUS_FILE_IS_A_DIRECTORY));
    let same = Some(Target { same_file: true, regular: true, writable: true, open: true });
    assert_eq!(name_step(true, 0, false, same), NameStep::Done(STATUS_OBJECT_NAME_COLLISION));
    assert_eq!(name_step(true, REPLACE_IF_EXISTS, false, same), NameStep::Done(STATUS_SUCCESS));
    assert_eq!(name_step(false, 0, false, same), NameStep::Done(STATUS_SUCCESS), "a rename onto its own name is a no-op");
    assert_eq!(name_step(true, REPLACE_IF_EXISTS, false, held(false, true)), NameStep::Proceed { remove_target: true });
}
