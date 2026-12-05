//! Host-testable policy and record layout for native directory notifications.

use alloc::string::String;

pub const FILE_NOTIFY_CHANGE_FILE_NAME: u32 = 0x0001;
pub const FILE_NOTIFY_CHANGE_DIR_NAME: u32 = 0x0002;
const FILE_NOTIFY_CHANGE_ATTRIBUTES: u32 = 0x0004;
const FILE_NOTIFY_CHANGE_SIZE: u32 = 0x0008;
const FILE_NOTIFY_CHANGE_LAST_WRITE: u32 = 0x0010;
const FILE_NOTIFY_CHANGE_LAST_ACCESS: u32 = 0x0020;
const FILE_NOTIFY_CHANGE_CREATION: u32 = 0x0040;
const FILE_NOTIFY_CHANGE_SECURITY: u32 = 0x0100;
/// Every change class a wait may ask for.
pub const FILE_NOTIFY_ALL: u32 = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME
    | FILE_NOTIFY_CHANGE_ATTRIBUTES | FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE
    | FILE_NOTIFY_CHANGE_LAST_ACCESS | FILE_NOTIFY_CHANGE_CREATION | FILE_NOTIFY_CHANGE_SECURITY;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;

pub const FILE_ACTION_ADDED: u32 = 1;
pub const FILE_ACTION_REMOVED: u32 = 2;
pub const FILE_ACTION_MODIFIED: u32 = 3;
pub const FILE_ACTION_RENAMED_OLD_NAME: u32 = 4;
pub const FILE_ACTION_RENAMED_NEW_NAME: u32 = 5;
pub const STATUS_NOTIFY_ENUM_DIR: u64 = 0x0000_010c;

/// The change classes one VFS directory-entry change belongs to: a name
/// change is a file-name or directory-name change by the entry's kind (and
/// a creation for a new entry), a write a size/write/access change, a
/// metadata change an attribute/security change. # C: O(1)
pub const fn filter_of(class: u32, is_dir: bool) -> u32 {
    let name = if is_dir { FILE_NOTIFY_CHANGE_DIR_NAME } else { FILE_NOTIFY_CHANGE_FILE_NAME };
    match class {
        vfs::DIRENT_CREATE => name | FILE_NOTIFY_CHANGE_CREATION,
        vfs::DIRENT_DELETE | vfs::DIRENT_MOVED_FROM | vfs::DIRENT_MOVED_TO => name,
        vfs::DIRENT_MODIFY => FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_LAST_ACCESS,
        vfs::DIRENT_ATTRIB => FILE_NOTIFY_CHANGE_ATTRIBUTES | FILE_NOTIFY_CHANGE_SECURITY,
        _ => 0,
    }
}

/// The `FILE_ACTION_*` a VFS directory-entry change reports. # C: O(1)
pub const fn action_of(class: u32) -> u32 {
    match class {
        vfs::DIRENT_CREATE => FILE_ACTION_ADDED,
        vfs::DIRENT_DELETE => FILE_ACTION_REMOVED,
        vfs::DIRENT_MOVED_FROM => FILE_ACTION_RENAMED_OLD_NAME,
        vfs::DIRENT_MOVED_TO => FILE_ACTION_RENAMED_NEW_NAME,
        _ => FILE_ACTION_MODIFIED,
    }
}

/// Actions a record list reports: an old name paired with the next
/// record's same cookie stays a rename, an unpaired old name is a removal,
/// a new name whose old half was not in the list is an addition. # C: O(N)
pub fn paired_actions(records: &[(u32, u32)]) -> alloc::vec::Vec<u32> {
    let mut actions: alloc::vec::Vec<u32> = records.iter().map(|(action, _)| *action).collect();
    let mut paired = alloc::vec![false; records.len()];
    for index in 0..records.len() {
        let (action, cookie) = records[index];
        if action == FILE_ACTION_RENAMED_OLD_NAME {
            let next = records.get(index + 1).filter(|(next_action, next_cookie)| *next_action == FILE_ACTION_RENAMED_NEW_NAME && *next_cookie == cookie);
            if next.is_some() { paired[index + 1] = true; } else { actions[index] = FILE_ACTION_REMOVED; }
        } else if action == FILE_ACTION_RENAMED_NEW_NAME && cookie != 0 && !paired[index] {
            actions[index] = FILE_ACTION_ADDED;
        }
    }
    actions
}

/// Encode `records` (action, name) as chained `FILE_NOTIFY_INFORMATION`
/// entries into at most `length` bytes; more than fits, or nothing, is
/// `STATUS_NOTIFY_ENUM_DIR`. # C: O(total name length)
pub fn encode_records(records: &[(u32, &str)], length: usize) -> Result<alloc::vec::Vec<u8>, u64> {
    let total: usize = records.iter().map(|(_, name)| record_size(name)).sum();
    if records.is_empty() || total > length { return Err(STATUS_NOTIFY_ENUM_DIR); }
    let mut bytes = alloc::vec![0u8; total];
    let mut at = 0;
    for (index, (action, name)) in records.iter().enumerate() {
        let size = encode_record(name, *action, &mut bytes[at..]).ok_or(STATUS_NOTIFY_ENUM_DIR)?;
        let next = if index + 1 == records.len() { 0 } else { size as u32 };
        bytes[at..at + 4].copy_from_slice(&next.to_le_bytes());
        at += size;
    }
    Ok(bytes)
}

pub const fn valid_filter(filter: u32) -> bool {
    filter != 0 && filter & !FILE_NOTIFY_ALL == 0
}

/// Admission before any handle is looked at: a status block is required,
/// the filter must name only known classes. An APC, a completion value, a
/// null event, a null or empty buffer and a subtree wait are all admitted.
/// # C: O(1)
pub const fn admit(io_status: u64, filter: u32) -> Result<(), u64> {
    if io_status == 0 { return Err(STATUS_ACCESS_VIOLATION); }
    if !valid_filter(filter) { return Err(STATUS_INVALID_PARAMETER); }
    Ok(())
}

/// Bytes of change record a wait may write: none without a buffer, which
/// makes every change report `STATUS_NOTIFY_ENUM_DIR`. # C: O(1)
pub const fn record_capacity(buffer: u64, length: u32) -> usize { if buffer == 0 { 0 } else { length as usize } }

/// Name a change below the watched directory reports: the directory
/// names from the watched directory down (outermost first), then the leaf,
/// joined with the NT separator. # C: O(len)
pub fn relative_name(inner_first: &[String], leaf: &str) -> String {
    let mut name = String::new();
    for component in inner_first.iter().rev() { name.push_str(component); name.push('\\'); }
    name.push_str(leaf);
    name
}

pub fn record_size(leaf: &str) -> usize {
    (12 + leaf.encode_utf16().count() * 2 + 3) & !3
}

pub fn encode_record(leaf: &str, action: u32, out: &mut [u8]) -> Option<usize> {
    let size = record_size(leaf);
    if out.len() < size { return None; }
    out[..size].fill(0);
    out[4..8].copy_from_slice(&action.to_le_bytes());
    let name_len = (leaf.encode_utf16().count() * 2) as u32;
    out[8..12].copy_from_slice(&name_len.to_le_bytes());
    for (index, unit) in leaf.encode_utf16().enumerate() {
        out[12 + index * 2..14 + index * 2].copy_from_slice(&unit.to_le_bytes());
    }
    Some(size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{string::String, vec};

    #[test]
    fn filters_require_a_known_change_class() {
        assert!(!valid_filter(0));
        assert!(valid_filter(FILE_NOTIFY_ALL));
        // FileSystemWatcher's default: last write, file name, directory name.
        assert!(valid_filter(FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME));
        assert!(valid_filter(FILE_NOTIFY_CHANGE_SECURITY));
        assert!(!valid_filter(0x80), "EA is not a class a wait may ask for");
        assert!(!valid_filter(0x200));
    }

    #[test]
    fn apc_event_buffer_and_subtree_shapes_are_admitted() {
        assert_eq!(admit(0x1000, FILE_NOTIFY_CHANGE_FILE_NAME), Ok(()));
        assert_eq!(admit(0, FILE_NOTIFY_CHANGE_FILE_NAME), Err(STATUS_ACCESS_VIOLATION));
        assert_eq!(admit(0x1000, 0), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(record_capacity(0, 512), 0);
        assert_eq!(record_capacity(0x2000, 512), 512);
    }

    #[test]
    fn a_nested_change_names_its_path_below_the_watched_directory() {
        assert_eq!(relative_name(&[], "a.txt"), "a.txt");
        let inner_first = vec![String::from("deep"), String::from("sub")];
        assert_eq!(relative_name(&inner_first, "a.txt"), "sub\\deep\\a.txt");
    }

    #[test]
    fn records_are_aligned_and_report_utf16_byte_length() {
        let mut out = [0u8; 32];
        let size = encode_record("é", 1, &mut out).unwrap();
        assert_eq!(size, record_size("é"));
        assert_eq!(size % 4, 0);
        assert_eq!(&out[4..8], &1u32.to_le_bytes());
        assert_eq!(&out[8..12], &2u32.to_le_bytes());
        assert_eq!(&out[12..14], &0x00e9u16.to_le_bytes());
    }

    #[test]
    fn changes_map_to_classes_and_actions() {
        assert_eq!(filter_of(vfs::DIRENT_CREATE, false), FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_CREATION);
        assert_eq!(filter_of(vfs::DIRENT_MOVED_TO, true), FILE_NOTIFY_CHANGE_DIR_NAME);
        assert_eq!(filter_of(vfs::DIRENT_MODIFY, false), FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_LAST_ACCESS);
        assert_eq!(filter_of(vfs::DIRENT_ATTRIB, false), FILE_NOTIFY_CHANGE_ATTRIBUTES | FILE_NOTIFY_CHANGE_SECURITY);
        assert_eq!(action_of(vfs::DIRENT_MODIFY), FILE_ACTION_MODIFIED);
        assert_eq!(action_of(vfs::DIRENT_MOVED_FROM), FILE_ACTION_RENAMED_OLD_NAME);
    }

    #[test]
    fn renames_pair_only_within_the_list() {
        let records = [(FILE_ACTION_RENAMED_OLD_NAME, 7), (FILE_ACTION_RENAMED_NEW_NAME, 7), (FILE_ACTION_RENAMED_OLD_NAME, 8), (FILE_ACTION_RENAMED_NEW_NAME, 9), (FILE_ACTION_MODIFIED, 0)];
        assert_eq!(paired_actions(&records), [FILE_ACTION_RENAMED_OLD_NAME, FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_REMOVED, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED]);
    }

    #[test]
    fn records_chain_and_overflow_is_enum_dir() {
        let bytes = encode_records(&[(FILE_ACTION_ADDED, "a"), (FILE_ACTION_REMOVED, "bc")], 64).unwrap();
        assert_eq!(&bytes[0..4], &16u32.to_le_bytes(), "the first entry chains to the next");
        assert_eq!(&bytes[16..20], &0u32.to_le_bytes(), "the last entry ends the chain");
        assert_eq!(&bytes[20..24], &FILE_ACTION_REMOVED.to_le_bytes());
        assert_eq!(encode_records(&[(FILE_ACTION_ADDED, "a")], 15), Err(STATUS_NOTIFY_ENUM_DIR));
        assert_eq!(encode_records(&[], 64), Err(STATUS_NOTIFY_ENUM_DIR), "no records: enumerate the directory");
    }

    #[test]
    fn short_output_is_rejected() {
        let mut out = [0u8; 15];
        assert!(encode_record("file", 2, &mut out).is_none());
    }
}
