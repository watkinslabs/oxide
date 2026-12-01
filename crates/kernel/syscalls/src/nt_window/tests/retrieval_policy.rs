use super::*;

#[test]
fn quit_and_error_are_not_successful_normal_messages() {
    assert_eq!(raw_result(true, 0, Some(WM_QUIT)), 0);
    assert_eq!(raw_result(true, 0, Some(0x100)), 1);
    assert_eq!(raw_result(true, 0, None), ERROR);
    assert_eq!(raw_result(true, 0xc0000008, Some(0x100)), ERROR);
    assert_eq!(raw_result(false, 0x8000001a, None), 0);
    assert_eq!(raw_result(false, 0, Some(WM_QUIT)), 1);
}

#[test]
fn a_retrieval_never_answers_pending() {
    // Callbacks run synchronously (`31fd`): no retrieval is suspended, so a
    // stray 0x103 status is a failed retrieval, never passed through.
    for get in [false, true] { assert_ne!(raw_result(get, 0x103, None), 0x103); }
}
