use super::super::cbt::*;

#[test]
fn cbt_codes_match_the_hook_abi() {
    assert_eq!([HCBT_MINMAX, HCBT_CREATEWND, HCBT_DESTROYWND, HCBT_ACTIVATE, HCBT_SYSCOMMAND, HCBT_SETFOCUS],
        [1, 3, 4, 5, 8, 9]);
}

#[test]
fn the_activate_record_is_mouse_then_the_active_window() {
    let bytes = activate_record(true, 0x1_0042);
    assert_eq!(bytes.len(), CBT_ACTIVATE_BYTES);
    assert_eq!(u32::from_le_bytes(bytes[..4].try_into().unwrap()), 1);
    assert_eq!(&bytes[4..8], &[0; 4]);
    assert_eq!(u64::from_le_bytes(bytes[8..].try_into().unwrap()), 0x1_0042);
    assert_eq!(activate_record(false, 0), [0; CBT_ACTIVATE_BYTES]);
}

#[test]
fn a_record_comes_back_only_with_a_whole_record_reply() {
    assert!(record_returned(8 + 16, 16));
    assert!(!record_returned(8, 16), "a bare result leaves the record");
    assert!(!record_returned(8 + 80, 0), "HCBT_CREATEWND copies nothing back");
    assert!(!record_returned(8 + 15, 16));
}

#[test]
fn any_nonzero_answer_vetoes() {
    assert!(!vetoed(0));
    assert!(vetoed(1));
    assert!(vetoed(u64::MAX));
}
