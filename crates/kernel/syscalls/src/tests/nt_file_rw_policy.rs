use super::*;

const SYNC: u32 = 0x20;
const ASYNC: u32 = 0;

/// Synchronous handles: none or -2 is the pointer, -1 writes at the end,
/// any other negative offset is refused; reads have no end-of-file offset.
#[test]
fn synchronous_offsets() {
    assert_eq!(start(SYNC, false, false, None), Ok(Start::Pointer));
    assert_eq!(start(SYNC, false, false, Some(-2)), Ok(Start::Pointer));
    assert_eq!(start(SYNC, false, false, Some(0)), Ok(Start::At(0)));
    assert_eq!(start(SYNC, true, false, Some(-1)), Ok(Start::End));
    assert_eq!(start(SYNC, false, false, Some(-1)), Err(STATUS_INVALID_PARAMETER));
    for at in -20..-2 {
        assert_eq!(start(SYNC, true, false, Some(at)), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(start(SYNC, false, false, Some(at)), Err(STATUS_INVALID_PARAMETER));
    }
    assert_eq!(start(0x40, true, true, Some(0)), Ok(Start::End));
}

/// Asynchronous handles need an explicit non-negative offset (writes may
/// name the end).
#[test]
fn asynchronous_offsets() {
    assert_eq!(start(ASYNC, false, false, None), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(start(ASYNC, true, false, None), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(start(ASYNC, false, false, Some(-2)), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(start(ASYNC, true, false, Some(-1)), Ok(Start::End));
    assert_eq!(start(ASYNC, false, false, Some(5)), Ok(Start::At(5)));
}

#[test]
fn zero_byte_read_is_end_of_file_only_when_bytes_were_asked() {
    assert_eq!(transfer_status(false, 0, 10), STATUS_END_OF_FILE);
    assert_eq!(transfer_status(false, 0, 0), STATUS_SUCCESS);
    assert_eq!(transfer_status(false, 3, 10), STATUS_SUCCESS);
    assert_eq!(transfer_status(true, 0, 10), STATUS_SUCCESS);
}

/// Failures leave the status block alone; asynchronous successes pend; a
/// read reaching EOF queues the APC only asynchronously; the port takes a
/// completion value without an APC, on any finished asynchronous call.
#[test]
fn outcomes_follow_the_reporting_table() {
    let o = outcome(SYNC, false, STATUS_INVALID_PARAMETER, true, 9);
    assert_eq!(o, Outcome { ret: STATUS_INVALID_PARAMETER, reports: false, queue_apc: false, post_port: false });
    let o = outcome(SYNC, false, STATUS_END_OF_FILE, true, 0);
    assert_eq!(o, Outcome { ret: STATUS_END_OF_FILE, reports: true, queue_apc: false, post_port: false });
    let o = outcome(ASYNC, false, STATUS_END_OF_FILE, true, 0);
    assert_eq!(o, Outcome { ret: STATUS_PENDING, reports: true, queue_apc: true, post_port: false });
    let o = outcome(SYNC, true, STATUS_SUCCESS, true, 0);
    assert_eq!(o, Outcome { ret: STATUS_SUCCESS, reports: true, queue_apc: true, post_port: false });
    let o = outcome(ASYNC, true, STATUS_SUCCESS, false, 7);
    assert_eq!(o, Outcome { ret: STATUS_PENDING, reports: true, queue_apc: false, post_port: true });
    let o = outcome(ASYNC, true, STATUS_INVALID_USER_BUFFER, false, 7);
    assert_eq!(o, Outcome { ret: STATUS_INVALID_USER_BUFFER, reports: false, queue_apc: false, post_port: true });
    assert!(!outcome(SYNC, true, STATUS_SUCCESS, false, 7).post_port);
}
