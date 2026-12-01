//! Windows created under HWND_MESSAGE form their own sibling set.
use super::*;
use alloc::vec;

fn scene() -> (WindowManager, WindowId, WindowId, WindowId) {
    let mut windows = WindowManager::new();
    let top = windows.create(7, None, 0).unwrap();
    let first = windows.create(7, None, 0).unwrap();
    let second = windows.create(7, None, 0).unwrap();
    for id in [first, second] { windows.set_message_only(id).unwrap(); }
    (windows, top, first, second)
}

#[test]
fn message_only_windows_are_not_desktop_top_levels() {
    let (windows, top, first, second) = scene();
    let list = windows.hwnd_list(HwndListFilter { window: None, children: false, thread: 0 });
    assert_eq!(list, vec![top]);
    assert_eq!(windows.find_child(None, None, 0, None), Some(top));
    assert_eq!(windows.sibling_set_of(first), vec![first, second]);
    assert_eq!(windows.sibling_set_of(top), vec![top]);
}

#[test]
fn message_only_search_and_relationships_stay_within_their_set() {
    let (windows, top, first, second) = scene();
    assert_eq!(windows.find_message_window(None, 0, None), Some(second));
    assert_eq!(windows.find_message_window(Some(second), 0, None), Some(first));
    assert_eq!(windows.find_message_window(Some(top), 0, None), None, "a desktop window is not a message sibling");
    assert_eq!(windows.window_relative(first, GW_HWNDFIRST), Some(second));
    assert_eq!(windows.window_relative(second, GW_HWNDNEXT), Some(first));
    assert_eq!(windows.window_relative(top, GW_HWNDNEXT), None);
}

#[test]
fn only_a_parentless_window_can_be_message_only() {
    let mut windows = WindowManager::new();
    let parent = windows.create(7, None, 0).unwrap();
    let child = windows.create(7, Some(parent), 0).unwrap();
    assert_eq!(windows.set_message_only(child), Err(WindowError::InvalidParent));
}
