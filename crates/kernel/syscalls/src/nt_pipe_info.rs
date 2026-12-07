//! File information a named-pipe end answers: `FileNameInformation` (the
//! pipe name below the device, with a leading separator),
//! `FileStandardInformation` (both quotas allocated, the bytes available to
//! read as the end of file), and the pipe classes. Ungated record layout and
//! admission.

use alloc::vec::Vec;

pub(crate) const FILE_NAME_INFORMATION: u32 = 9;
pub(crate) const FILE_STANDARD_INFORMATION: u32 = 5;
pub(crate) const FILE_PIPE_INFORMATION: u32 = 23;
pub(crate) const FILE_PIPE_LOCAL_INFORMATION: u32 = 24;
/// `FILE_NAME_INFORMATION` header plus its one-character name array.
const NAME_INFORMATION_SIZE: u32 = 8;
const PIPE_INFORMATION_SIZE: u32 = 8;
const PIPE_LOCAL_INFORMATION_SIZE: u32 = 40;
/// Severity bits of an NT error status: a completion that reports nothing.
pub(crate) const SEVERITY_ERROR: u32 = 0xc000_0000;
/// `FILE_READ_ATTRIBUTES`: every class but the name reads the end's attributes.
pub(crate) const FILE_READ_ATTRIBUTES: u32 = 0x0080;
const STATUS_ACCESS_DENIED: u32 = 0xc000_0022;
const NAME_LENGTH_FIELD: usize = 4;
const STANDARD_INFORMATION_SIZE: u32 = 24;
const STATUS_SUCCESS: u32 = 0;
const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;

/// Fixed record size of a class a pipe end answers; `None` for others. # C: O(1)
pub(crate) const fn record_size(class: u32) -> Option<u32> {
    match class {
        FILE_NAME_INFORMATION => Some(NAME_INFORMATION_SIZE),
        FILE_STANDARD_INFORMATION => Some(STANDARD_INFORMATION_SIZE),
        FILE_PIPE_INFORMATION => Some(PIPE_INFORMATION_SIZE),
        FILE_PIPE_LOCAL_INFORMATION => Some(PIPE_LOCAL_INFORMATION_SIZE),
        _ => None,
    }
}

/// Whether a pipe end answers `class` here. # C: O(1)
pub(crate) const fn answers(class: u32) -> bool { record_size(class).is_some() }

/// Admission of one query: a record shorter than the class's fixed part
/// first, then `FILE_READ_ATTRIBUTES` on the handle for every class but the
/// name. A disconnected end is judged after this. # C: O(1)
pub(crate) const fn admit(class: u32, length: u32, read_attributes: bool) -> Result<(), u32> {
    let Some(size) = record_size(class) else { return Err(STATUS_INVALID_PARAMETER); };
    if length < size { return Err(STATUS_INFO_LENGTH_MISMATCH); }
    if class != FILE_NAME_INFORMATION && !read_attributes { return Err(STATUS_ACCESS_DENIED); }
    Ok(())
}
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;

/// A class a device opened itself does not answer: a record shorter than a
/// sized class is refused for its length first. # C: O(1)
pub(crate) const fn unanswered_status(class: u32, length: u32) -> u32 {
    match record_size(class) { Some(size) if length < size => STATUS_INFO_LENGTH_MISMATCH, _ => STATUS_NOT_IMPLEMENTED }
}

/// `FileFsDeviceInformation`, the one volume class a pipe end answers.
pub(crate) const FILE_FS_DEVICE_INFORMATION: u32 = 4;
const FILE_DEVICE_NAMED_PIPE: u32 = 0x0000_0011;
const FILE_DEVICE_ALLOW_APPCONTAINER_TRAVERSAL: u32 = 0x0002_0000;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;
const STATUS_NOT_IMPLEMENTED: u32 = 0xc000_0002;

/// `NtQueryVolumeInformationFile` on a pipe end: the named-pipe device
/// type for `FileFsDeviceInformation`, nothing else. # C: O(1)
pub(crate) fn volume_information(class: u32, length: u32) -> Result<[u8; 8], u32> {
    if class != FILE_FS_DEVICE_INFORMATION { return Err(STATUS_NOT_IMPLEMENTED); }
    if length < 8 { return Err(STATUS_BUFFER_TOO_SMALL); }
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&FILE_DEVICE_NAMED_PIPE.to_le_bytes());
    out[4..8].copy_from_slice(&FILE_DEVICE_ALLOW_APPCONTAINER_TRAVERSAL.to_le_bytes());
    Ok(out)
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
        assert!(answers(9) && answers(5) && answers(23) && answers(24) && !answers(4) && !answers(25));
        assert_eq!(admit(5, 23, true), Err(STATUS_INFO_LENGTH_MISMATCH));
        assert_eq!(admit(9, 7, true), Err(STATUS_INFO_LENGTH_MISMATCH));
        assert_eq!(admit(9, 8, false), Ok(()), "the name needs no right");
    }

    #[test]
    fn a_device_refuses_a_short_sized_record_before_the_class() {
        assert_eq!(unanswered_status(FILE_NAME_INFORMATION, 0), STATUS_INFO_LENGTH_MISMATCH);
        assert_eq!(unanswered_status(FILE_NAME_INFORMATION, 512), STATUS_NOT_IMPLEMENTED);
        assert_eq!(unanswered_status(4, 0), STATUS_NOT_IMPLEMENTED, "an unsized class");
    }

    #[test]
    fn a_pipe_end_is_a_named_pipe_device_for_its_volume() {
        let out = volume_information(FILE_FS_DEVICE_INFORMATION, 128).unwrap();
        assert_eq!(&out[0..4], &0x11u32.to_le_bytes());
        assert_eq!(&out[4..8], &0x0002_0000u32.to_le_bytes());
        assert_eq!(volume_information(FILE_FS_DEVICE_INFORMATION, 7), Err(STATUS_BUFFER_TOO_SMALL));
        assert_eq!(volume_information(1, 128), Err(STATUS_NOT_IMPLEMENTED));
    }

    #[test]
    fn pipe_classes_need_read_attributes_after_the_length_check() {
        for class in [FILE_PIPE_INFORMATION, FILE_PIPE_LOCAL_INFORMATION, FILE_STANDARD_INFORMATION] {
            assert_eq!(admit(class, 64, false), Err(STATUS_ACCESS_DENIED), "class {class}");
            assert_eq!(admit(class, 64, true), Ok(()));
        }
        assert_eq!(admit(FILE_PIPE_LOCAL_INFORMATION, 39, false), Err(STATUS_INFO_LENGTH_MISMATCH), "length before access");
        assert_eq!(admit(FILE_PIPE_INFORMATION, 7, true), Err(STATUS_INFO_LENGTH_MISMATCH));
    }
}
