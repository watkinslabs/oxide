use super::*;
use ipc::win32_menu::track_loop::{classify, LoopAction, VK_ESCAPE, VK_F10, WM_CHAR, WM_KEYDOWN, WM_LBUTTONDOWN,
    WM_LBUTTONUP, WM_MOUSEMOVE, WM_RBUTTONDBLCLK, WM_RBUTTONUP, WM_SYSCHAR, WM_SYSKEYDOWN};

#[test]
fn the_cancel_request_is_recognised_whatever_its_parameters() {
    assert_eq!(classify(ipc::win32_menu::track::WM_CANCELMODE, 9, 9), LoopAction::Cancel);
}

#[test]
fn pointer_messages_carry_the_point_from_the_message_parameter() {
    let lparam = (10u64 | (20u64 << 16)) as i64;
    assert_eq!(classify(WM_LBUTTONDOWN, 0, lparam), LoopAction::ButtonDown { point: (10, 20), right: false });
    assert_eq!(classify(WM_RBUTTONDBLCLK, 0, lparam), LoopAction::ButtonDown { point: (10, 20), right: true });
    assert_eq!(classify(WM_LBUTTONUP, 0, lparam), LoopAction::ButtonUp { point: (10, 20), right: false });
    assert_eq!(classify(WM_RBUTTONUP, 0, lparam), LoopAction::ButtonUp { point: (10, 20), right: true });
    assert_eq!(classify(WM_MOUSEMOVE, 0, lparam), LoopAction::Move { point: (10, 20) });
    assert_eq!(classify(0x0207, 0, lparam), LoopAction::Pointer);
}

#[test]
fn a_negative_pointer_coordinate_stays_negative() {
    let lparam = ((-5i16 as u16 as u64) | ((-9i16 as u16 as u64) << 16)) as i64;
    assert_eq!(classify(WM_MOUSEMOVE, 0, lparam), LoopAction::Move { point: (-5, -9) });
}

#[test]
fn key_messages_separate_virtual_keys_from_characters() {
    assert_eq!(classify(WM_KEYDOWN, VK_ESCAPE as u64, 0), LoopAction::Key { vk: VK_ESCAPE });
    assert_eq!(classify(WM_SYSKEYDOWN, VK_F10 as u64, 0), LoopAction::Key { vk: VK_F10 });
    assert_eq!(classify(WM_CHAR, 'x' as u64, 0), LoopAction::Char { ch: 'x' as u16 });
    assert_eq!(classify(WM_SYSCHAR, 'x' as u64, 0), LoopAction::Char { ch: 'x' as u16 });
    // A release, and WM_UNICHAR at the end of the keyboard range, are
    // removed without action rather than dispatched.
    assert_eq!(classify(0x0101, 0, 0), LoopAction::Keyboard);
    assert_eq!(classify(0x0109, 0, 0), LoopAction::Keyboard);
}

#[test]
fn the_wheel_is_inside_the_tracked_pointer_range() {
    assert_eq!(classify(0x020a, 0, 0), LoopAction::Pointer);
    assert_eq!(classify(0x020e, 0, 0), LoopAction::Pointer);
}

#[test]
fn everything_outside_the_tracked_ranges_is_dropped_by_the_loop() {
    assert_eq!(classify(0x000f, 0, 0), LoopAction::Other);
    assert_eq!(classify(0x0113, 0, 0), LoopAction::Other);
}

#[test]
fn the_session_remembers_which_window_shows_which_menu() {
    let mut session = MenuSession::new(7);
    session.opened(1, 100);
    session.opened(2, 200);
    assert_eq!(session.window_of(1), Some(100));
    assert_eq!(session.window_of(2), Some(200));
    assert_eq!(session.window_of(3), None);
    assert_eq!(session.innermost_first(), alloc::vec![(2, 200), (1, 100)]);
    assert_eq!(session.closed(2), Some(200));
    assert_eq!(session.closed(2), None);
    assert_eq!(session.closed(1), Some(100));
    assert!(session.innermost_first().is_empty());
}

#[test]
fn end_menu_raises_the_stop_flag_once_and_wakes_the_owner() {
    let mut cancel = MenuCancel::new(7);
    assert_eq!(cancel.end(), Some(7));
    assert!(cancel.exit);
    assert_eq!(cancel.end(), None);
}

#[test]
fn cancel_mode_ends_only_the_menu_its_window_owns_or_shows() {
    let mut cancel = MenuCancel::new(7);
    assert_eq!(cancel.end_for(0), None);
    assert_eq!(cancel.end_for(9), None);
    assert!(!cancel.exit);
    cancel.top_popup = 11;
    assert_eq!(cancel.end_for(11), Some(7));
    assert_eq!(cancel.end_for(7), None);
    let mut cancel = MenuCancel::new(7);
    assert_eq!(cancel.end_for(7), Some(7));
}

#[test]
fn reopening_a_menu_replaces_its_window_rather_than_duplicating_it() {
    let mut session = MenuSession::new(7);
    session.opened(1, 100);
    session.opened(1, 101);
    assert_eq!(session.innermost_first(), alloc::vec![(1, 101)]);
    assert_eq!(session.window_of(1), Some(101));
}

#[test]
fn destroying_the_window_a_bar_menu_is_drawn_in_ends_its_tracking() {
    // A bar is drawn in its owner, so the owner is the active menu window
    // from the start; any other window of the thread leaves it open.
    let mut cancel = MenuCancel::bar(7);
    assert_eq!(cancel.end_for_destroy(0), None);
    assert_eq!(cancel.end_for_destroy(9), None);
    assert!(!cancel.exit);
    assert_eq!(cancel.end_for_destroy(7), Some(7));
    assert!(cancel.exit);
    assert_eq!(cancel.end_for_destroy(7), None);
}

#[test]
fn destroying_a_popup_menus_owner_leaves_it_to_the_window_showing_it() {
    // A popup is drawn in its own window: before that opens nothing is
    // active, and afterwards only that window's destruction ends tracking.
    let mut cancel = MenuCancel::new(7);
    assert_eq!(cancel.end_for_destroy(7), None);
    cancel.top_popup = 11;
    assert_eq!(cancel.end_for_destroy(7), None);
    assert_eq!(cancel.end_for_destroy(11), Some(7));
}
