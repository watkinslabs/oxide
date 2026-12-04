//! `NtPrivilegeCheck`: entry stride, verdict, write-back, BOOLEAN width.

use super::*;

const SE_SHUTDOWN: u64 = 19;
const SE_CHANGE_NOTIFY: u64 = 23;

/// `LUID_AND_ATTRIBUTES` is 4-byte packed: entries sit 12 bytes apart.
#[test]
fn entries_are_twelve_bytes_apart() {
    assert_eq!(entry_address(0x1000, 0), Some(0x1008));
    assert_eq!(entry_address(0x1000, 1), Some(0x1014));
    assert_eq!(entry_address(0x1000, 2), Some(0x1020));
}

/// The verdict is one byte, so a caller's adjacent stack bytes survive.
#[test]
fn verdict_is_one_byte() {
    assert_eq!(result_record(true), [1]);
    assert_eq!(result_record(false), [0]);
    assert_eq!(RESULT_BYTES, 1);
}

/// Request attributes are ignored: `Attributes == 0` still counts a held
/// privilege, and the entry comes back marked used-for-access.
#[test]
fn request_attributes_ignored_and_used_entries_marked() {
    let held = |luid| luid == SE_CHANGE_NOTIFY;
    let mut entries = [(SE_CHANGE_NOTIFY, 0u32)];
    assert!(check(&mut entries, 0, held));
    assert_eq!(entries[0].1, SE_PRIVILEGE_USED_FOR_ACCESS);
    let mut entries = [(SE_SHUTDOWN, 2u32)];
    assert!(!check(&mut entries, 0, held));
    assert_eq!(entries[0].1, 2, "unheld entry unchanged");
}

#[test]
fn all_necessary_versus_any() {
    let held = |luid| luid == SE_CHANGE_NOTIFY;
    let mut entries = [(SE_CHANGE_NOTIFY, 0u32), (SE_SHUTDOWN, 0u32)];
    assert!(check(&mut entries, 0, held));
    let mut entries = [(SE_CHANGE_NOTIFY, 0u32), (SE_SHUTDOWN, 0u32)];
    assert!(!check(&mut entries, PRIVILEGE_SET_ALL_NECESSARY, held));
    let mut empty: [(u64, u32); 0] = [];
    assert!(check(&mut empty, PRIVILEGE_SET_ALL_NECESSARY, held), "zero required, all held");
    assert!(!check(&mut empty, 0, held));
}
