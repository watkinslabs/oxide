//! `NtQueryIoCompletion` admission: one information class, the basic class,
//! whose record is one `ULONG` and must be asked for exactly.

pub(crate) const BASIC_INFORMATION_SIZE: u32 = 4;
const IO_COMPLETION_BASIC_INFORMATION: u32 = 0;
pub(crate) const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
pub(crate) const STATUS_OBJECT_TYPE_MISMATCH: u64 = 0xc000_0024;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
const STATUS_INFO_LENGTH_MISMATCH: u64 = 0xc000_0004;

/// An admitted information class.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Class { Basic }

/// A null buffer and an unknown class are invalid before anything else. # C: O(1)
pub(crate) const fn admit(class: u32, buffer: u64, _length: u32) -> Result<Class, u64> {
    if buffer == 0 { return Err(STATUS_INVALID_PARAMETER); }
    match class { IO_COMPLETION_BASIC_INFORMATION => Ok(Class::Basic), _ => Err(STATUS_INVALID_PARAMETER) }
}

/// Any length but the record's own is a mismatch. # C: O(1)
pub(crate) const fn length_status(class: Class, length: u32) -> Option<u64> {
    match class { Class::Basic if length == BASIC_INFORMATION_SIZE => None, Class::Basic => Some(STATUS_INFO_LENGTH_MISMATCH) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_basic_class_with_a_buffer_is_admitted() {
        assert_eq!(admit(0, 0x1000, 4), Ok(Class::Basic));
        assert_eq!(admit(0, 0, 4), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(admit(1, 0x1000, 4), Err(STATUS_INVALID_PARAMETER));
    }

    #[test]
    fn the_basic_record_must_be_asked_for_exactly() {
        assert_eq!(length_status(Class::Basic, 4), None);
        assert_eq!(length_status(Class::Basic, 3), Some(STATUS_INFO_LENGTH_MISMATCH));
        assert_eq!(length_status(Class::Basic, 8), Some(STATUS_INFO_LENGTH_MISMATCH));
    }
}
