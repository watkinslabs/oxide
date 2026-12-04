//! A mapped file refuses truncation and shrink, never growth.

use super::*;

#[test]
fn open_truncate_of_a_mapped_file_is_refused() {
    assert_eq!(open_truncate_status(true), Some(STATUS_USER_MAPPED_FILE));
    assert_eq!(open_truncate_status(false), None);
    assert_eq!(STATUS_USER_MAPPED_FILE, 0xc000_0243);
}

#[test]
fn shrink_of_a_mapped_file_is_refused_and_growth_allowed() {
    assert_eq!(set_eof_status(true, 8192, 0), Some(STATUS_USER_MAPPED_FILE));
    assert_eq!(set_eof_status(true, 8192, 4096), Some(STATUS_USER_MAPPED_FILE));
    assert_eq!(set_eof_status(true, 8192, 8192), None);
    assert_eq!(set_eof_status(true, 8192, 16384), None);
    assert_eq!(set_eof_status(false, 8192, 0), None);
}
