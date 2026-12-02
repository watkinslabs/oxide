use super::*;
use super::super::styles::WS_CHILD;
const TID: u64 = 41;
const WM_KEYDOWN: u32 = 0x0100;
const WM_SYSKEYDOWN: u32 = 0x0104;
const WM_SYSKEYUP: u32 = 0x0105;
const WM_SYSCHAR: u32 = 0x0106;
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

#[test]
fn typed_ahead_key_reaches_the_focus_at_retrieval() {
    let (mut s, _, list, combo) = dialog();
    key(&mut s, list, WM_SYSKEYDOWN, KEY_T);
    s.post_display_char(list, WinMessage { hwnd: Some(list), message: WM_SYSCHAR, wparam: 't' as u64, lparam: 1 }).unwrap();
    key(&mut s, list, WM_SYSKEYDOWN, VK_DOWN);
    let first = s.peek_for_thread(TID, ALL, true).unwrap();
    assert_eq!((first.hwnd, first.message), (Some(list), WM_SYSKEYDOWN));
    let ch = s.peek_for_thread(TID, ALL, true).unwrap();
    assert_eq!((ch.hwnd, ch.message), (Some(list), WM_SYSCHAR), "a character goes where its key went");
    // The mnemonic moves focus while the next key is still queued.
    s.set_focus(TID, Some(combo)).unwrap();
    let down = s.peek_for_thread(TID, ALL, true).unwrap();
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
