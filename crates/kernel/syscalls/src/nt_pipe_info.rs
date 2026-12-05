//! File information a named-pipe end answers besides its pipe classes:
//! `FileNameInformation` (the pipe name below the device, with a leading
//! separator) and `FileStandardInformation` (both quotas allocated, the
//! bytes available to read as the end of file). Ungated record layout.

use alloc::vec::Vec;

pub(crate) const FILE_NAME_INFORMATION: u32 = 9;
pub(crate) const FILE_STANDARD_INFORMATION: u32 = 5;
/// `FILE_NAME_INFORMATION` header plus its one-character name array.
const NAME_INFORMATION_SIZE: u32 = 8;
const NAME_LENGTH_FIELD: usize = 4;
const STANDARD_INFORMATION_SIZE: u32 = 24;
const STATUS_SUCCESS: u32 = 0;
const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;

/// Whether a pipe end answers `class` here. # C: O(1)
pub(crate) const fn answers(class: u32) -> bool { class == FILE_NAME_INFORMATION || class == FILE_STANDARD_INFORMATION }

/// A record shorter than the class's fixed part. # C: O(1)
pub(crate) const fn length_status(class: u32, length: u32) -> Option<u32> {
    let size = if class == FILE_NAME_INFORMATION { NAME_INFORMATION_SIZE } else { STANDARD_INFORMATION_SIZE };
    if length < size { Some(STATUS_INFO_LENGTH_MISMATCH) } else { None }
}

/// `FileNameInformation` for pipe `name` into `capacity` bytes: the full
/// name length is reported; a name that does not fit is cut with
/// `STATUS_BUFFER_OVERFLOW`. # C: O(name)
pub(crate) fn name_information(name: &str, capacity: usize) -> (u32, Vec<u8>) {
    let mut units: Vec<u16> = Vec::with_capacity(name.len() + 1);
    units.push(u16::from(b'\\'));
    units.extend(name.encode_utf16());
    let name_bytes = units.len() * 2;
    let full = NAME_LENGTH_FIELD + name_bytes;
    let (status, size) = if full > capacity { (STATUS_BUFFER_OVERFLOW, capacity) } else { (STATUS_SUCCESS, full) };
    let mut out = Vec::with_capacity(full);
    out.extend_from_slice(&(name_bytes as u32).to_le_bytes());
    for unit in units { out.extend_from_slice(&unit.to_le_bytes()); }
    out.truncate(size);
    (status, out)
}

/// `FileStandardInformation`: allocation is both quotas, end of file the
/// bytes available, one link, neither delete pending nor a directory. # C: O(1)
pub(crate) fn standard_information(inbound_quota: u32, outbound_quota: u32, available: u32) -> [u8; STANDARD_INFORMATION_SIZE as usize] {
    let mut out = [0u8; STANDARD_INFORMATION_SIZE as usize];
    out[0..8].copy_from_slice(&(u64::from(inbound_quota) + u64::from(outbound_quota)).to_le_bytes());
    out[8..16].copy_from_slice(&u64::from(available).to_le_bytes());
    out[16..20].copy_from_slice(&1u32.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_carries_a_leading_separator_and_its_full_length() {
        let (status, out) = name_information("lrpc\\a", 64);
        assert_eq!(status, STATUS_SUCCESS);
        assert_eq!(&out[0..4], &14u32.to_le_bytes(), "seven UTF-16 units");
        assert_eq!(&out[4..6], &u16::from(b'\\').to_le_bytes());
        assert_eq!(&out[6..8], &u16::from(b'l').to_le_bytes());
        assert_eq!(out.len(), 18);
    }

    #[test]
    fn a_name_that_does_not_fit_is_cut_with_buffer_overflow() {
        let (status, out) = name_information("svcctl", 8);
        assert_eq!(status, STATUS_BUFFER_OVERFLOW);
        assert_eq!(out.len(), 8);
        assert_eq!(&out[0..4], &14u32.to_le_bytes(), "the full length is still reported");
    }

    #[test]
    fn standard_information_reports_quotas_and_available_bytes() {
        let out = standard_information(4096, 1024, 7);
        assert_eq!(&out[0..8], &5120u64.to_le_bytes());
        assert_eq!(&out[8..16], &7u64.to_le_bytes());
        assert_eq!(&out[16..20], &1u32.to_le_bytes());
        assert_eq!(&out[20..24], &[0, 0, 0, 0]);
        assert!(answers(9) && answers(5) && !answers(4));
        assert_eq!(length_status(5, 23), Some(STATUS_INFO_LENGTH_MISMATCH));
        assert_eq!(length_status(9, 7), Some(STATUS_INFO_LENGTH_MISMATCH));
        assert_eq!(length_status(9, 8), None);
    }
}
