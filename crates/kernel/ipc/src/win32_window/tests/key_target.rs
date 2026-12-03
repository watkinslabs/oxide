use super::*;
use super::super::styles::WS_CHILD;
const TID: u64 = 41;
const WM_KEYDOWN: u32 = 0x0100;
const WM_SYSKEYDOWN: u32 = 0x0104;
const WM_SYSKEYUP: u32 = 0x0105;
const WM_SYSCHAR: u32 = 0x0106;
const WM_CHAR: u32 = 0x0102;
const VK_MENU: u64 = 0x12;
const VK_DOWN: u64 = 0x28;
const KEY_T: u64 = 0x54;
const ALL: MessageFilter = MessageFilter { hwnd: None, first: 0, last: u32::MAX };

fn dialog() -> (WindowManager, WindowId, WindowId, WindowId) {
    let mut s = WindowManager::new();
    let top = s.create(TID, None, 0).unwrap();
    let list = s.create(TID, Some(top), 0).unwrap();
    let combo = s.create(TID, Some(top), 0).unwrap();
    for id in [list, combo] { s.set_window_styles(id, WS_CHILD, 0).unwrap(); }
    s.set_active(Some(top)).unwrap();
    s.set_focus(TID, Some(list)).unwrap();
    (s, top, list, combo)
}
fn key(s: &mut WindowManager, at: WindowId, message: u32, vkey: u64) {
    s.post_compositor_key(at, WinMessage { hwnd: Some(at), message, wparam: vkey, lparam: 1 }).unwrap();
}
/// Retrieve as GetMessage does: a posted message before queued input.
fn retrieve(s: &mut WindowManager) -> WinMessage {
    let (selected, message, _) = s.inspect_retrieval_for_thread(TID, ALL, 0).unwrap();
    assert_eq!(s.read_selected_for_thread(TID, selected, true), Some(message));
    message
}
/// TranslateMessage of one retrieved key: its character is posted to the
/// window the key was retrieved for.
fn translate(s: &mut WindowManager, key: WinMessage) {
    let us = crate::win32_window::kbd_layout::KbdLayout::us(0x0409_0409);
    let translation = crate::win32_window::kbd_layout::translate(key.message, key.wparam, key.lparam, |vkey, scan| crate::win32_window::kbd_layout::to_unicode(&us, vkey, scan, &s.keyboard_state(TID), &mut 0));
    let Some((message, wparam, lparam)) = translation.posts[0] else { return; };
    let hwnd = key.hwnd.unwrap();
    s.post_to_window(hwnd, WinMessage { hwnd: Some(hwnd), message, wparam, lparam }).unwrap();
}

#[test]
fn typed_ahead_key_reaches_the_focus_at_retrieval() {
    let (mut s, _, list, combo) = dialog();
    key(&mut s, list, WM_SYSKEYDOWN, KEY_T);
    key(&mut s, list, WM_SYSKEYDOWN, VK_DOWN);
    let first = s.peek_for_thread(TID, ALL, true).unwrap();
    assert_eq!((first.hwnd, first.message), (Some(list), WM_SYSKEYDOWN));
    translate(&mut s, first);
    let ch = retrieve(&mut s);
    assert_eq!((ch.hwnd, ch.message, ch.wparam), (Some(list), WM_SYSCHAR, 't' as u64), "a character goes where its key went");
    // The mnemonic moves focus while the next key is still queued.
    s.set_focus(TID, Some(combo)).unwrap();
    let down = retrieve(&mut s);
    assert_eq!((down.hwnd, down.wparam), (Some(combo), VK_DOWN));
}

#[test]
fn without_focus_the_active_window_takes_a_system_key() {
    let (mut s, top, list, _) = dialog();
    key(&mut s, list, WM_KEYDOWN, KEY_T);
    s.set_focus(TID, None).unwrap();
    let message = s.peek_for_thread(TID, ALL, true).unwrap();
    assert_eq!((message.hwnd, message.message), (Some(top), WM_SYSKEYDOWN));
}

#[test]
fn a_destroyed_window_does_not_take_queued_keys() {
    // Alt+S presses a dialog's button; the dialog closes before the Alt
    // release is retrieved. The release reaches the new focus and the
    // thread's key state no longer holds Alt.
    let (mut s, _, list, _) = dialog();
    let dlg = s.create(TID, None, 0).unwrap();
    s.set_focus(TID, Some(dlg)).unwrap();
    key(&mut s, dlg, WM_SYSKEYDOWN, VK_MENU);
    assert_eq!(s.peek_for_thread(TID, ALL, true).unwrap().wparam, VK_MENU);
    key(&mut s, dlg, WM_SYSKEYUP, VK_MENU);
    s.set_focus(TID, Some(list)).unwrap();
    s.destroy(dlg).unwrap();
    let up = s.peek_for_thread(TID, ALL, true).unwrap();
    assert_eq!((up.hwnd, up.wparam), (Some(list), VK_MENU));
    assert_eq!(s.key_state(TID, VK_MENU as i32) & 0x80, 0, "Alt is released");
}

#[test]
fn a_key_with_no_window_left_still_updates_key_state() {
    let mut s = WindowManager::new();
    let dlg = s.create(TID, None, 0).unwrap();
    s.set_focus(TID, Some(dlg)).unwrap();
    key(&mut s, dlg, WM_SYSKEYDOWN, VK_MENU);
    s.peek_for_thread(TID, ALL, true).unwrap();
    key(&mut s, dlg, WM_SYSKEYUP, VK_MENU);
    s.destroy(dlg).unwrap();
    assert!(s.peek_for_thread(TID, ALL, true).is_none());
    assert_eq!(s.key_state(TID, VK_MENU as i32) & 0x80, 0, "Alt is released");
}

/// A tab control stacked over the edit view it contains: the display reports
/// keys on the tab, which never holds the focus.
fn editor() -> (WindowManager, WindowId, WindowId) {
    let mut s = WindowManager::new();
    let top = s.create(TID, None, 0).unwrap();
    let view = s.create(TID, Some(top), 0).unwrap();
    let tab = s.create(TID, Some(top), 0).unwrap();
    for id in [view, tab] { s.set_window_styles(id, WS_CHILD, 0).unwrap(); }
    s.set_active(Some(top)).unwrap();
    s.set_focus(TID, Some(view)).unwrap();
    (s, view, tab)
}
#[test]
fn a_key_reported_on_a_sibling_and_its_character_reach_the_focus() {
    let (mut s, view, tab) = editor();
    assert_eq!(s.keyboard_target(tab), view);
    let at = s.keyboard_target(tab);
    key(&mut s, at, WM_KEYDOWN, KEY_T);
    let down = s.peek_for_thread(TID, ALL, true).unwrap();
    translate(&mut s, down);
    let ch = s.peek_for_thread(TID, ALL, true).unwrap();
    assert_eq!((down.hwnd, down.message), (Some(view), WM_KEYDOWN));
    assert_eq!((ch.hwnd, ch.message, ch.wparam), (Some(view), WM_CHAR, 't' as u64));
}

#[test]
fn a_character_translated_after_a_focus_change_goes_where_its_key_went() {
    let (mut s, view, tab) = editor();
    let at = s.keyboard_target(tab);
    key(&mut s, at, WM_KEYDOWN, KEY_T);
    let down = s.peek_for_thread(TID, ALL, true).unwrap();
    assert_eq!(down.hwnd, Some(view));
    // The focus moves between retrieval and translation.
    s.set_focus(TID, Some(tab)).unwrap();
    translate(&mut s, down);
    let ch = s.peek_for_thread(TID, ALL, true).unwrap();
    assert_eq!((ch.hwnd, ch.message), (Some(view), WM_CHAR), "a character goes where its key went");
}

#[test]
fn another_top_level_window_of_the_process_does_not_take_the_focus_keys() {
    let (mut s, view, _) = editor();
    let other = s.create(TID, None, 0).unwrap();
    assert_eq!(s.keyboard_target(other), view);
    s.set_focus(TID, None).unwrap();
    assert_eq!(Some(s.keyboard_target(other)), s.active_window(), "with no focus the active window takes the keys");
}
