//! `ObjectHandleFlagInformation`: two-byte record, admission order, magic handles.

use super::*;

/// The Win32 `SetHandleInformation` path passes the two-byte record with
/// length 2; it must be admitted and clear `Inherit` on a pipe end.
#[test]
fn two_byte_record_is_admitted_and_decoded_per_byte() {
    assert_eq!(admit(OBJECT_HANDLE_FLAG_INFORMATION, 2), Ok(()));
    assert_eq!(flags_from_record([0, 0]), 0);
    assert_eq!(flags_from_record([1, 0]), HANDLE_FLAG_INHERIT);
    assert_eq!(flags_from_record([0, 1]), HANDLE_FLAG_PROTECT_FROM_CLOSE);
    // Any nonzero BOOLEAN is TRUE.
    assert_eq!(flags_from_record([0xff, 7]), HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE);
}

/// A longer buffer is fine; only the first two bytes are the record.
#[test]
fn longer_buffer_is_admitted() {
    assert_eq!(admit(OBJECT_HANDLE_FLAG_INFORMATION, 8), Ok(()));
}

/// Class is checked first, then length.
#[test]
fn class_then_length_refusal_order() {
    assert_eq!(admit(0, 0), Err(STATUS_NOT_IMPLEMENTED));
    assert_eq!(admit(5, 2), Err(STATUS_NOT_IMPLEMENTED));
    assert_eq!(admit(OBJECT_HANDLE_FLAG_INFORMATION, 1), Err(STATUS_INVALID_BUFFER_SIZE));
    assert_eq!(admit(OBJECT_HANDLE_FLAG_INFORMATION, 0), Err(STATUS_INVALID_BUFFER_SIZE));
}

#[test]
fn query_record_round_trips_table_flags() {
    for flags in 0..4 { assert_eq!(flags_from_record(record_from_flags(flags)), flags); }
    assert_eq!(record_from_flags(HANDLE_FLAG_INHERIT), [1, 0]);
    assert_eq!(record_from_flags(HANDLE_FLAG_PROTECT_FROM_CLOSE), [0, 1]);
}

/// Server handles are 32-bit: the full-width pseudo-handles truncate onto
/// the magic values; table handles and thread-token values do not.
#[test]
fn magic_handles_are_the_callers_process_thread_and_process_token() {
    for raw in [u64::MAX, u64::MAX - 1, !3u64, !5u64, 0x7fff_ffff] { assert!(is_magic(server_handle(raw), false), "{raw:#x}"); }
    for raw in [0, 4, 0x10004, !4u64] { assert!(!is_magic(server_handle(raw), false), "{raw:#x}"); }
    assert!(is_magic(server_handle(!4u64), true), "the thread token is named while impersonating");
}
