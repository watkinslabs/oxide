//! A change wakes only the target thread's queue, and only when the changed
//! classes meet the masks that thread's wait set.
use super::*;
use crate::win32_window::queue_status::{QS_ALLINPUT, QS_ALLPOSTMESSAGE, QS_KEY, QS_PAINT, QS_POSTMESSAGE, QS_SENDMESSAGE};
use crate::win32_window::{MessageFilter, WinMessage, WindowId, WindowRect, WM_TIMER};

const OWNER: u64 = 7;
const OTHER: u64 = 8;
const WM_USER: u32 = 0x0400;
const WM_KEYDOWN: u32 = 0x0100;
const WS_VISIBLE: u32 = 0x1000_0000;
const EVERY: u32 = QS_ALLINPUT | QS_ALLPOSTMESSAGE;

fn message(window: Option<WindowId>) -> WinMessage { WinMessage { hwnd: window, message: WM_USER, wparam: 0, lparam: 0 } }

/// Two threads parked on every class; answers the manager, `OWNER`'s window
/// and the two threads' lists.
fn parked() -> (WindowManager, WindowId, Arc<WaitList>, Arc<WaitList>) {
    let mut state = WindowManager::new();
    let window = state.create(OWNER, None, 0).unwrap();
    let rect = WindowRect { left: 0, top: 0, right: 50, bottom: 50 };
    state.set_window_styles(window, WS_VISIBLE, 0).unwrap();
    state.set_visible(window, true).unwrap();
    state.set_rect(window, rect).unwrap();
    state.set_client_rect(window, rect).unwrap();
    for id in state.window_handles() { if state.begin_paint(id).is_ok() { state.end_paint(id).unwrap(); } }
    let owner = state.queue_wait(OWNER, EVERY, EVERY);
    let other = state.queue_wait(OTHER, EVERY, EVERY);
    assert!(state.take_signalled().is_empty(), "beginning a wait signalled a queue");
    (state, window, owner, other)
}

/// The signalled lists are exactly `owner`'s.
fn woke_only(state: &mut WindowManager, owner: &Arc<WaitList>) {
    let lists = state.take_signalled();
    assert_eq!(lists.len(), 1, "a change woke {} queues", lists.len());
    assert!(Arc::ptr_eq(&lists[0], owner), "a change woke another thread's queue");
    assert!(state.take_signalled().is_empty(), "a taken signal stayed set");
}

#[test]
fn the_wake_decision_meets_the_changed_classes_with_the_masks() {
    assert!(signals(QS_POSTMESSAGE, QS_POSTMESSAGE, 0));
    assert!(signals(QS_KEY, 0, QS_KEY));
    assert!(!signals(QS_POSTMESSAGE, QS_SENDMESSAGE, QS_SENDMESSAGE));
    assert!(!signals(QS_PAINT, 0, 0));
}

#[test]
fn each_thread_waits_on_a_list_of_its_own() {
    let (mut state, _, owner, other) = parked();
    assert!(!Arc::ptr_eq(&owner, &other));
    assert!(Arc::ptr_eq(&owner, &state.queue_wait(OWNER, QS_POSTMESSAGE, 0)), "a second wait took a new list");
}

#[test]
fn a_window_post_wakes_the_window_owner_only() {
    let (mut state, window, owner, _) = parked();
    state.post_to_window(window, message(Some(window))).unwrap();
    woke_only(&mut state, &owner);
}

#[test]
fn a_thread_post_wakes_that_thread_only() {
    let (mut state, _, owner, _) = parked();
    state.post_to_thread(OWNER, message(None)).unwrap();
    woke_only(&mut state, &owner);
}

#[test]
fn a_quit_wakes_that_thread_only() {
    let (mut state, _, owner, _) = parked();
    state.post_quit(OWNER, 0);
    woke_only(&mut state, &owner);
}

#[test]
fn keyboard_input_wakes_the_window_owner_only() {
    let (mut state, window, owner, _) = parked();
    state.post_compositor_key(window, WinMessage { hwnd: Some(window), message: WM_KEYDOWN, wparam: 0x41, lparam: 1 }).unwrap();
    woke_only(&mut state, &owner);
}

#[test]
fn a_key_readdressed_wakes_its_thread_only() {
    let (mut state, window, owner, _) = parked();
    state.post_compositor_key(window, WinMessage { hwnd: Some(window), message: WM_KEYDOWN, wparam: 0x41, lparam: 1 }).unwrap();
    let _ = state.take_signalled();
    state.retarget_keyboard(OWNER);
    woke_only(&mut state, &owner);
}

#[test]
fn hardware_input_wakes_the_window_owner_only() {
    let (mut state, window, owner, _) = parked();
    state.post_input_to_window(window, WinMessage { hwnd: Some(window), message: 0x0201, wparam: 0, lparam: 0 }).unwrap();
    woke_only(&mut state, &owner);
}

#[test]
fn new_damage_wakes_the_window_owner_only() {
    let (mut state, window, owner, _) = parked();
    state.invalidate(window, None).unwrap();
    woke_only(&mut state, &owner);
}

#[test]
fn a_timer_armed_wakes_its_owner_only() {
    let (mut state, window, owner, _) = parked();
    state.set_timer(OWNER, Some(window), WM_TIMER, 1, 100, 0, 0).unwrap();
    woke_only(&mut state, &owner);
}

#[test]
fn a_signal_without_a_message_wakes_the_named_thread_only() {
    let (mut state, _, owner, _) = parked();
    state.signal_queue(OWNER, QS_SENDMESSAGE);
    woke_only(&mut state, &owner);
}

#[test]
fn a_change_outside_the_masks_wakes_nothing() {
    let (mut state, window, _, _) = parked();
    let owner = state.queue_wait(OWNER, QS_SENDMESSAGE, QS_SENDMESSAGE);
    state.post_to_window(window, message(Some(window))).unwrap();
    assert!(state.take_signalled().is_empty(), "a post woke a wait for sent work only");
    state.signal_queue(OWNER, QS_SENDMESSAGE);
    woke_only(&mut state, &owner);
}

#[test]
fn a_thread_without_a_queue_has_no_waiter_to_signal() {
    let mut state = WindowManager::new();
    state.signal_queue(OWNER, EVERY);
    assert!(state.take_signalled().is_empty());
    assert!(state.peek_for_thread(OWNER, MessageFilter { hwnd: None, first: 0, last: 0 }, false).is_none());
}
