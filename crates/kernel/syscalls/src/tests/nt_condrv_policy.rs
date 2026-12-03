use super::*;

#[test]
fn device_members_match_exactly_below_a_case_blind_device_path() {
    assert_eq!(device_member("\\Device\\ConDrv"), Some(Ok(DeviceMember::Bare)));
    assert_eq!(device_member("\\device\\condrv\\Server"), Some(Ok(DeviceMember::Server)));
    assert_eq!(device_member("\\Device\\ConDrv\\CurrentOut"), Some(Ok(DeviceMember::CurrentOut)));
    assert_eq!(device_member("\\Device\\ConDrv\\server"), Some(Err(STATUS_OBJECT_NAME_NOT_FOUND)));
    assert_eq!(device_member("\\Device\\ConDrvX"), None);
    assert_eq!(device_member("\\Device\\Con"), None);
    assert_eq!(device_member("\\Device\\NamedPipe\\x"), None);
}

#[test]
fn a_server_or_connection_answers_reference_and_a_console_answers_connection() {
    assert_eq!(relative_member("Reference", false), Ok(RelativeMember::Reference));
    assert_eq!(relative_member("Connection", true), Ok(RelativeMember::Connection));
    assert_eq!(relative_member("Connection", false), Err(STATUS_OBJECT_NAME_NOT_FOUND));
    assert_eq!(relative_member("Reference", true), Err(STATUS_OBJECT_NAME_NOT_FOUND));
}

#[test]
fn the_bare_device_opens_input_for_reading_and_output_for_writing_only() {
    assert_eq!(bare_device_is_output(FILE_READ_DATA, false), Err(STATUS_INVALID_HANDLE));
    assert_eq!(bare_device_is_output(FILE_READ_DATA, true), Ok(false));
    assert_eq!(bare_device_is_output(FILE_WRITE_DATA, true), Ok(true));
    assert_eq!(bare_device_is_output(FILE_READ_DATA | FILE_WRITE_DATA, true), Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn a_console_handle_reports_the_console_device_type() {
    assert_eq!(device_information(FILE_FS_DEVICE_INFORMATION, 8), (0, alloc::vec![0x50, 0, 0, 0, 0, 0, 2, 0]));
    assert_eq!(device_information(FILE_FS_DEVICE_INFORMATION, 7).0, STATUS_BUFFER_TOO_SMALL);
    assert_eq!(device_information(1, 64).0, STATUS_NOT_IMPLEMENTED);
}

#[test]
fn a_launched_process_asks_for_a_console_of_its_own() {
    assert_eq!(INITIAL_CONSOLE_HANDLE, 0xffff_ffff_ffff_ffff);
}
