//! Information every file handle answers whatever owns the object behind it
//! (the object server's default file information): the handle's access, the
//! open's mode and its completion-notification modes. Also the status a file
//! service gives a pseudo handle naming a process or thread. Ungated.

pub(crate) const FILE_ACCESS_INFORMATION: u32 = 8;
pub(crate) const FILE_MODE_INFORMATION: u32 = 16;
pub(crate) const FILE_IO_COMPLETION_NOTIFICATION_INFORMATION: u32 = 41;
const RECORD_SIZE: u32 = 4;
/// One past the last file information class.
const FILE_MAXIMUM_INFORMATION: u32 = 84;
const STATUS_INVALID_INFO_CLASS: u32 = 0xc000_0003;
/// `STATUS_NOT_IMPLEMENTED`: a class an object-server file does not answer.
pub(crate) const STATUS_NOT_IMPLEMENTED: u32 = 0xc000_0002;
const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;
const STATUS_OBJECT_TYPE_MISMATCH: u32 = 0xc000_0024;
/// `FILE_SYNCHRONOUS_IO_ALERT`.
const FILE_SYNCHRONOUS_IO_ALERT: u32 = 0x0000_0010;
/// `FILE_SYNCHRONOUS_IO_NONALERT`.
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
/// `NtCurrentProcess()`, `NtCurrentThread()`.
const CURRENT_PROCESS: u32 = 0xffff_ffff;
const CURRENT_THREAD: u32 = 0xffff_fffe;

/// A class outside the information class range, judged before the handle.
/// # C: O(1)
pub(crate) const fn class_status(class: u32) -> Option<u32> {
    if class == 0 || class >= FILE_MAXIMUM_INFORMATION { Some(STATUS_INVALID_INFO_CLASS) } else { None }
}

/// Whether `class` is one of the default classes. # C: O(1)
pub(crate) const fn answers(class: u32) -> bool {
    matches!(class, FILE_ACCESS_INFORMATION | FILE_MODE_INFORMATION | FILE_IO_COMPLETION_NOTIFICATION_INFORMATION)
}

/// The open's mode bits from how its I/O completes. # C: O(1)
pub(crate) const fn mode(synchronous: bool, alertable: bool) -> u32 {
    if !synchronous { 0 } else if alertable { FILE_SYNCHRONOUS_IO_ALERT } else { FILE_SYNCHRONOUS_IO_NONALERT }
}

/// One default class's record: a single `ULONG`. # C: O(1)
pub(crate) const fn encode(class: u32, length: u32, access: u32, mode: u32, completion_modes: u32) -> Result<[u8; 4], u32> {
    if length < RECORD_SIZE { return Err(STATUS_INFO_LENGTH_MISMATCH); }
    let value = match class { FILE_ACCESS_INFORMATION => access, FILE_MODE_INFORMATION => mode, _ => completion_modes };
    Ok(value.to_le_bytes())
}

/// A pseudo handle naming the current process or thread has no file:
/// `STATUS_OBJECT_TYPE_MISMATCH` from every file information service.
/// # C: O(1)
pub(crate) const fn pseudo_handle_status(handle: u32) -> Option<u32> {
    if handle == CURRENT_PROCESS || handle == CURRENT_THREAD { Some(STATUS_OBJECT_TYPE_MISMATCH) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_classes_answer_one_ulong() {
        assert!(answers(8) && answers(16) && answers(41) && !answers(9));
        assert_eq!(encode(FILE_ACCESS_INFORMATION, 4, 0x0010_0000, 0, 0), Ok(0x0010_0000u32.to_le_bytes()));
        assert_eq!(encode(FILE_MODE_INFORMATION, 8, 0, mode(true, false), 0), Ok(0x20u32.to_le_bytes()));
        assert_eq!(encode(FILE_IO_COMPLETION_NOTIFICATION_INFORMATION, 4, 0, 0, 3), Ok(3u32.to_le_bytes()));
        assert_eq!(encode(FILE_ACCESS_INFORMATION, 3, 1, 0, 0), Err(STATUS_INFO_LENGTH_MISMATCH));
        assert_eq!((mode(false, true), mode(true, true)), (0, 0x10));
    }

    #[test]
    fn classes_out_of_range_are_invalid_before_any_handle() {
        assert_eq!(class_status(0), Some(STATUS_INVALID_INFO_CLASS));
        assert_eq!(class_status(0xdead_beef), Some(STATUS_INVALID_INFO_CLASS));
        assert_eq!(class_status(84), Some(STATUS_INVALID_INFO_CLASS));
        assert_eq!(class_status(83), None);
        assert_eq!(class_status(FILE_ACCESS_INFORMATION), None);
    }

    #[test]
    fn process_and_thread_pseudo_handles_are_the_wrong_type() {
        assert_eq!(pseudo_handle_status(0xffff_ffff), Some(STATUS_OBJECT_TYPE_MISMATCH));
        assert_eq!(pseudo_handle_status(0xffff_fffe), Some(STATUS_OBJECT_TYPE_MISMATCH));
        assert_eq!(pseudo_handle_status(4), None);
    }
}
