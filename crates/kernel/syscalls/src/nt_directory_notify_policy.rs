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
/// Every change class a wait may ask for. Only the two name classes have a
/// producer (dirent create/delete); a wait for the others alone stays
/// pending until cancelled or closed.
pub const FILE_NOTIFY_ALL: u32 = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME
    | FILE_NOTIFY_CHANGE_ATTRIBUTES | FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE
    | FILE_NOTIFY_CHANGE_LAST_ACCESS | FILE_NOTIFY_CHANGE_CREATION | FILE_NOTIFY_CHANGE_SECURITY;
const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;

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
    fn short_output_is_rejected() {
        let mut out = [0u8; 15];
        assert!(encode_record("file", 2, &mut out).is_none());
    }
}
