// CreateIoCompletionPort / SetFileCompletionNotificationModes status ladder.

use super::*;

const OVERLAPPED: Target = Target::File { overlapped: true, bound: false };

#[test]
fn an_overlapped_unbound_file_binds_to_a_modifiable_port() {
    assert_eq!(bind_status(OVERLAPPED, Port::Found), STATUS_SUCCESS);
    assert_eq!(bind_status(OVERLAPPED, Port::Missing), STATUS_INVALID_HANDLE);
    assert_eq!(bind_status(OVERLAPPED, Port::NotPort), STATUS_OBJECT_TYPE_MISMATCH);
    assert_eq!(bind_status(OVERLAPPED, Port::NoModifyState), STATUS_ACCESS_DENIED);
}

#[test]
fn the_file_is_judged_before_its_port() {
    let synchronous = Target::File { overlapped: false, bound: false };
    let bound = Target::File { overlapped: true, bound: true };
    for port in [Port::Found, Port::Missing, Port::NotPort] {
        assert_eq!(bind_status(synchronous, port), STATUS_INVALID_PARAMETER);
        assert_eq!(bind_status(bound, port), STATUS_INVALID_PARAMETER);
        assert_eq!(bind_status(Target::Missing, port), STATUS_INVALID_HANDLE);
        assert_eq!(bind_status(Target::NotFile, port), STATUS_OBJECT_TYPE_MISMATCH);
    }
}

#[test]
fn modes_need_an_overlapped_file() {
    assert_eq!(modes_status(OVERLAPPED), STATUS_SUCCESS);
    assert_eq!(modes_status(Target::File { overlapped: true, bound: true }), STATUS_SUCCESS);
    assert_eq!(modes_status(Target::File { overlapped: false, bound: false }), STATUS_INVALID_PARAMETER);
    assert_eq!(modes_status(Target::NotFile), STATUS_OBJECT_TYPE_MISMATCH);
}

#[test]
fn short_records_report_per_class() {
    assert_eq!(length_status(FILE_COMPLETION_INFORMATION, 15), Some(STATUS_INVALID_PARAMETER_3));
    assert_eq!(length_status(FILE_COMPLETION_INFORMATION, 16), None);
    assert_eq!(length_status(FILE_IO_COMPLETION_NOTIFICATION_INFORMATION, 3), Some(STATUS_INFO_LENGTH_MISMATCH));
    assert_eq!(length_status(FILE_IO_COMPLETION_NOTIFICATION_INFORMATION, 4), None);
    assert!(is_completion_class(30) && is_completion_class(41) && !is_completion_class(13));
}

#[test]
fn the_handle_signal_follows_the_modes_when_the_signal_is_due() {
    assert!(signals_handle(Some(0)));
    assert!(signals_handle(Some(0x1)), "skipping the port keeps the handle signal");
    assert!(!signals_handle(Some(0x2)));
    assert!(signals_handle(None));
}
