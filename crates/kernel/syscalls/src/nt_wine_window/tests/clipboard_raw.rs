//! Clipboard ordinal admission and the two parameter-record layouts.
use super::*;

#[test]
fn the_family_claims_exactly_its_own_ordinals() {
    for ordinal in [ADD_FORMAT_LISTENER, REMOVE_FORMAT_LISTENER, CHANGE_CLIPBOARD_CHAIN, COUNT_FORMATS,
        EMPTY_CLIPBOARD, ENUM_FORMATS, GET_DATA, SET_DATA, GET_FORMAT_NAME, GET_OWNER, GET_VIEWER,
        SET_VIEWER, GET_SEQUENCE_NUMBER, GET_OPEN_WINDOW, GET_PRIORITY_FORMAT, GET_UPDATED_FORMATS,
        IS_FORMAT_AVAILABLE] {
        assert!(claims(ordinal), "{ordinal:#x}");
    }
    // The open and close ordinals belong to the transaction entry, not here.
    assert!(!claims(0x1351));
    assert!(!claims(0x14c2));
    assert!(!claims(0x0000));
}

#[test]
fn the_updated_formats_query_reports_no_access_and_short_buffers_as_the_reference_does() {
    assert_eq!(updated_formats(0, 0x1000, 4, 1), Err(ERROR_NOACCESS));
    assert_eq!(updated_formats(0x2000, 0x1000, 4, 4), Ok(()));
    assert_eq!(updated_formats(0x2000, 0x1000, 4, 5), Err(ERROR_INSUFFICIENT_BUFFER));
    // No buffer: an empty clipboard answers TRUE, anything else is a fault.
    assert_eq!(updated_formats(0x2000, 0, 8, 0), Ok(()));
    assert_eq!(updated_formats(0x2000, 0, 8, 1), Err(ERROR_NOACCESS));
}

#[test]
fn an_empty_clipboard_answers_zero_before_the_priority_list_is_examined() {
    assert_eq!(priority_precheck(true, 0, 0), Some(0));
    assert_eq!(priority_precheck(false, 0, 0x1000), Some(-1));
    assert_eq!(priority_precheck(false, 2, 0x1000), None);
}

#[test]
fn every_refusal_names_the_reference_last_error() {
    assert_eq!(last_error(ClipboardError::NotOpen), 1418);
    assert_eq!(last_error(ClipboardError::InvalidLockSequence), 5);
    assert_eq!(last_error(ClipboardError::InvalidWindow), 1400);
    assert_eq!(last_error(ClipboardError::NotFound), 1168);
    assert_eq!(set_status(ClipboardError::NotOpen), 0xc001_058a);
    assert_eq!(set_status(ClipboardError::NoMemory), 0xc000_0017);
}

#[test]
fn a_short_buffer_asks_for_a_retry_with_the_stored_size() {
    let reply = get_params_reply(GetOutcome::Overflow { size: 4096 }, 4096, 0x5000);
    assert_eq!((reply.ret, reply.size, reply.data_size, reply.copy), (0, 4096, Some(4096), false));
    let reply = get_params_reply(GetOutcome::Unmarshal { seqno: 9 }, 12, 0x5000);
    assert_eq!((reply.ret, reply.data_size, reply.seqno, reply.copy), (0, Some(u64::MAX), Some(9), true));
    assert_eq!(get_params_reply(GetOutcome::Bytes, 12, 0x5000).ret, 0x5000);
    assert_eq!(get_params_reply(GetOutcome::Handle(0x77), 12, 0x5000).ret, 0x77);
    assert_eq!(get_params_reply(GetOutcome::Failed(ClipboardError::NotFound), 0, 0x5000).last_error, Some(1168));
}

#[test]
fn the_parameter_records_keep_their_field_order() {
    assert_eq!((GET_PARAMS_DATA, GET_PARAMS_SIZE, GET_PARAMS_DATA_SIZE, GET_PARAMS_SEQNO, GET_PARAMS_DATA_ONLY), (0, 8, 16, 24, 28));
    assert_eq!((SET_PARAMS_DATA, SET_PARAMS_SIZE, SET_PARAMS_CACHE_ONLY, SET_PARAMS_SEQNO), (0, 8, 16, 20));
}

#[test]
fn the_transfer_and_priority_bounds_are_the_ones_the_wiring_applies() {
    assert_eq!(MAX_FORMAT_BYTES, 64 * 1024 * 1024);
    assert_eq!(MAX_PRIORITY_FORMATS, 4096);
}
