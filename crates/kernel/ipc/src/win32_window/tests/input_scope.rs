//! Focus, activation and capture per thread input (KI-1760).
use super::super::*;

/// Window `owner` creates, with a queue for each of `tids`.
fn manager(tids: &[u64]) -> WindowManager {
    let mut state = WindowManager::new();
    for tid in tids { state.create(*tid, None, 0).unwrap(); }
    state
}

#[test]
fn two_threads_of_one_process_keep_their_own_focus_and_activation() {
    let mut state = manager(&[7, 8]);
    let (a, b) = (state.create(7, None, 0).unwrap(), state.create(8, None, 0).unwrap());
    state.enter_thread(Some(7)); state.set_focus(7, Some(a)).unwrap(); state.set_active(Some(a)).unwrap();
    state.enter_thread(Some(8)); assert_eq!((state.focused(), state.active_window()), (None, None), "8's input is its own");
    state.set_focus(8, Some(b)).unwrap();
    state.enter_thread(Some(7)); assert_eq!((state.focused(), state.active_window()), (Some(a), Some(a)));
    state.enter_thread(Some(8)); assert_eq!(state.focused(), Some(b));
}

#[test]
fn focus_takes_only_a_window_on_the_callers_input_until_attached() {
    let mut state = manager(&[7, 8]);
    let b = state.create(8, None, 0).unwrap();
    state.enter_thread(Some(7));
    assert_eq!(state.set_focus(7, Some(b)), Err(WindowError::WrongThread));
    state.attach_thread_input(7, 8, true).unwrap();
    state.enter_thread(Some(7));
    assert_eq!(state.set_focus(7, Some(b)), Ok(None), "attached, 8's window is on 7's input");
    state.enter_thread(Some(8)); assert_eq!(state.focused(), Some(b), "the one shared input");
}

#[test]
fn an_attach_shares_the_targets_input_and_a_detach_starts_empty() {
    let mut state = manager(&[7, 8]);
    let (a, b) = (state.create(7, None, 0).unwrap(), state.create(8, None, 0).unwrap());
    state.enter_thread(Some(7)); state.set_focus(7, Some(a)).unwrap();
    state.enter_thread(Some(8)); state.set_focus(8, Some(b)).unwrap();
    state.attach_thread_input(7, 8, true).unwrap();
    state.enter_thread(Some(7)); assert_eq!(state.focused(), Some(b), "7 reads 8's input; its own is gone");
    state.attach_thread_input(7, 8, false).unwrap();
    state.enter_thread(Some(7)); assert_eq!(state.focused(), None, "a detached thread gets a fresh input");
    state.enter_thread(Some(8)); assert_eq!(state.focused(), Some(b));
}

#[test]
fn a_destroyed_window_leaves_every_parked_input() {
    let mut state = manager(&[7, 8]);
    let a = state.create(7, None, 0).unwrap();
    state.enter_thread(Some(7)); state.set_focus(7, Some(a)).unwrap(); state.set_active(Some(a)).unwrap();
    state.enter_thread(Some(8));
    state.destroy(a).unwrap();
    state.enter_thread(Some(7)); assert_eq!((state.focused(), state.active_window()), (None, None));
}

#[test]
fn a_request_with_no_thread_sees_the_input_that_last_took_activation() {
    let mut state = manager(&[7, 8]);
    let b = state.create(8, None, 0).unwrap();
    state.enter_thread(None); assert_eq!(state.active_window(), None, "nothing activated yet");
    state.enter_thread(Some(8)); state.set_active(Some(b)).unwrap(); state.set_focus(8, Some(b)).unwrap();
    state.enter_thread(Some(7));
    state.enter_thread(None); assert_eq!((state.active_window(), state.focused()), (Some(b), Some(b)));
}

#[test]
fn capture_takes_a_window_of_an_attached_thread_only() {
    let mut state = manager(&[7, 8]);
    let b = state.create(8, None, 0).unwrap();
    state.enter_thread(Some(7));
    assert_eq!(state.set_capture(7, b), Err(WindowError::WrongThread));
    state.attach_thread_input(7, 8, true).unwrap();
    state.enter_thread(Some(7));
    assert_eq!(state.set_capture(7, b), Ok(None));
    state.enter_thread(Some(8)); assert_eq!(state.captured(), Some(b), "one capture for the shared input");
}
