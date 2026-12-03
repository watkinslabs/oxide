use super::*;
const VK_CAPITAL: u8 = 0x14;
fn setup() -> (WindowManager, WindowId) {
    let mut state = WindowManager::new(); let id = state.create(11, None, 0).unwrap(); (state, id)
}
fn key(state: &mut WindowManager, id: WindowId, key: u8, pressed: bool) -> Result<(), WindowError> {
    state.post_compositor_key(id, WinMessage { hwnd: Some(id), message: if pressed { WM_KEYDOWN } else { WM_KEYUP },
        wparam: key as u64, lparam: 1 })
}
fn next(state: &mut WindowManager) -> Option<WinMessage> {
    state.peek_for_thread(11, MessageFilter { hwnd: None, first: 0, last: 0 }, true)
}

#[test]
fn control_state_tracks_consumed_keydown_before_already_queued_release() {
    let (mut state, id) = setup();
    key(&mut state, id, VK_LCONTROL, true).unwrap();
    key(&mut state, id, VK_LCONTROL, false).unwrap();
    assert_eq!(state.async_key_state(VK_LCONTROL as i32), 1);
    assert_eq!(state.async_key_state(VK_LCONTROL as i32), 0);
    assert_eq!(state.key_state(11, VK_CONTROL as i32), 0);
    assert_eq!(next(&mut state).unwrap().wparam, VK_CONTROL as u64);
    assert_ne!(state.key_state(11, VK_CONTROL as i32) as u16 & 0x8000, 0);
    assert_ne!(state.keyboard_state(11)[VK_LCONTROL as usize] & DOWN, 0);
    next(&mut state).unwrap();
    assert_eq!(state.key_state(11, VK_CONTROL as i32) as u16 & 0x8000, 0);
}

#[test]
fn both_shift_sides_keep_generic_down_until_last_release() {
    let (mut state, id) = setup();
    for (keycode, pressed) in [(VK_LSHIFT, true), (VK_RSHIFT, true), (VK_LSHIFT, false)] {
        key(&mut state, id, keycode, pressed).unwrap(); next(&mut state).unwrap();
        assert_ne!(state.key_state(11, VK_SHIFT as i32) as u16 & 0x8000, 0);
    }
    key(&mut state, id, VK_RSHIFT, false).unwrap(); next(&mut state).unwrap();
    assert_eq!(state.key_state(11, VK_SHIFT as i32) as u16 & 0x8000, 0);
}

#[test]
fn toggle_changes_on_new_press_not_repeat_or_release() {
    let (mut state, id) = setup();
    for (pressed, expected) in [(true, 0x81), (true, 0x81), (false, 1), (true, 0x80), (false, 0)] {
        key(&mut state, id, VK_CAPITAL, pressed).unwrap(); next(&mut state).unwrap();
        assert_eq!(state.keyboard_state(11)[VK_CAPITAL as usize], expected);
    }
}

#[test]
fn peek_without_remove_and_posted_key_messages_do_not_advance_input_state() {
    let (mut state, id) = setup();
    let filter = MessageFilter { hwnd: None, first: 0, last: 0 };
    key(&mut state, id, VK_LCONTROL, true).unwrap();
    assert!(state.peek_for_thread(11, filter, false).is_some());
    assert_eq!(state.key_state(11, VK_CONTROL as i32), 0);
    next(&mut state).unwrap();
    state.post_to_window(id, WinMessage { hwnd: Some(id), message: WM_KEYUP, wparam: VK_LCONTROL as u64, lparam: 1 }).unwrap();
    next(&mut state).unwrap();
    assert_ne!(state.key_state(11, VK_CONTROL as i32) as u16 & 0x8000, 0);
}

#[test]
fn queue_full_does_not_change_async_or_synchronous_key_state() {
    let (mut state, id) = setup();
    let message = WinMessage { hwnd: Some(id), message: WM_CLOSE, wparam: 0, lparam: 0 };
    while state.post_to_window(id, message).is_ok() {}
    assert_eq!(key(&mut state, id, VK_LCONTROL, true), Err(WindowError::QueueFull));
    assert_eq!(state.async_key_state(VK_LCONTROL as i32), 0);
    assert_eq!(state.key_state(11, VK_CONTROL as i32), 0);
    assert_eq!(state.keyboard_state(11), [0; KEY_COUNT]);
}

#[test]
fn keyboard_override_is_thread_local_masked_and_not_physical() {
    let (mut state, _) = setup();
    let mut bytes = [0; KEY_COUNT]; bytes[VK_CONTROL as usize] = 0xff;
    state.set_keyboard_state(11, &bytes);
    assert_eq!(state.key_state(11, VK_CONTROL as i32), -127);
    assert_eq!(state.keyboard_state(11)[VK_CONTROL as usize], 0x81);
    assert_eq!(state.keyboard_state(22), [0; KEY_COUNT]);
    assert_eq!(state.async_key_state(VK_CONTROL as i32), 0);
    assert_eq!(state.async_key_state(-1), 0);
    assert_eq!(state.async_key_state(256), 0);
}

#[test]
fn queue_full_release_preserves_accepted_down_state() {
    let (mut state, id) = setup();
    key(&mut state, id, VK_LCONTROL, true).unwrap(); next(&mut state).unwrap();
    let message = WinMessage { hwnd: Some(id), message: WM_CLOSE, wparam: 0, lparam: 0 };
    while state.post_to_window(id, message).is_ok() {}
    assert_eq!(key(&mut state, id, VK_LCONTROL, false), Err(WindowError::QueueFull));
    assert_ne!(state.async_key_state(VK_LCONTROL as i32) as u16 & 0x8000, 0);
    assert_ne!(state.key_state(11, VK_CONTROL as i32) as u16 & 0x8000, 0);
}

#[test]
fn generic_modifier_uses_scan_and_extended_bit_for_sided_state() {
    let (mut state, id) = setup();
    for (vk, scan, flags, side) in [(VK_CONTROL, 0x1d, EXTENDED, VK_RCONTROL), (VK_SHIFT, RIGHT_SHIFT_SCAN, 0, VK_RSHIFT)] {
        state.post_compositor_key(id, WinMessage { hwnd: Some(id), message: WM_KEYDOWN, wparam: vk as u64,
            lparam: (1 | ((scan as u32) << 16) | flags) as i64 }).unwrap();
        next(&mut state).unwrap();
        assert_ne!(state.key_state(11, side as i32) as u16 & 0x8000, 0);
    }
}

/// The application's loop: retrieve through the live selection, translate
/// every retrieved key the way TranslateMessage does, and post its character
/// to the key's window. Answers (message, wParam) in retrieval order.
fn pump(state: &mut WindowManager) -> Vec<(u32, u64)> {
    use crate::win32_window::kbd_layout::translate;
    let all = MessageFilter { hwnd: None, first: 0, last: 0 };
    let mut order = Vec::new();
    while let Ok((selected, message, _)) = state.inspect_retrieval_for_thread(11, all, 0) {
        assert_eq!(state.read_selected_for_thread(11, selected, true), Some(message));
        order.push((message.message, message.wparam));
        let us = crate::win32_window::kbd_layout::KbdLayout::us(0x0409_0409);
        let translation = translate(message.message, message.wparam, message.lparam, |vkey, scan| crate::win32_window::kbd_layout::to_unicode(&us, vkey, scan, &state.keyboard_state(11), &mut 0));
        if let Some((character, unit, lparam)) = translation.posts[0] {
            let hwnd = message.hwnd.unwrap();
            state.post_to_window(hwnd, WinMessage { hwnd: Some(hwnd), message: character, wparam: unit, lparam }).unwrap();
        }
    }
    order
}
const WM_CHAR: u32 = 0x0102;

/// Typing faster than the application retrieves: Ctrl+A then "ox". Each
/// character is made when its key-down is translated, so it follows that
/// key-down and precedes the input queued after it; the edit sees Ctrl+A
/// select all before "ox" replaces it.
#[test]
fn a_translated_character_follows_its_key_down_and_precedes_later_input() {
    const VK_A: u8 = 0x41;
    const VK_O: u8 = 0x4f;
    let (mut state, id) = setup();
    key(&mut state, id, VK_LCONTROL, true).unwrap();
    key(&mut state, id, VK_A, true).unwrap();
    key(&mut state, id, VK_A, false).unwrap();
    key(&mut state, id, VK_LCONTROL, false).unwrap();
    key(&mut state, id, VK_O, true).unwrap();
    key(&mut state, id, VK_O, false).unwrap();
    assert_eq!(pump(&mut state), [(WM_KEYDOWN, VK_CONTROL as u64), (WM_KEYDOWN, VK_A as u64), (WM_CHAR, 0x01), (WM_KEYUP, VK_A as u64),
        (WM_KEYUP, VK_CONTROL as u64), (WM_KEYDOWN, VK_O as u64), (WM_CHAR, u64::from(b'o')), (WM_KEYUP, VK_O as u64)]);
}

/// "Hello World" typed as keys: one character per key-down, with Shift and
/// the caps-lock toggle read from the key state the retrieval keeps.
#[test]
fn typed_keys_make_exactly_one_character_each() {
    const VK_SPACE: u8 = 0x20;
    let (mut state, id) = setup();
    let tap = |state: &mut WindowManager, vk: u8| { key(state, id, vk, true).unwrap(); key(state, id, vk, false).unwrap(); };
    key(&mut state, id, VK_LSHIFT, true).unwrap();
    tap(&mut state, b'H');
    key(&mut state, id, VK_LSHIFT, false).unwrap();
    for vk in *b"ELLO" { tap(&mut state, vk); }
    tap(&mut state, VK_SPACE);
    tap(&mut state, VK_CAPITAL);
    tap(&mut state, b'W');
    tap(&mut state, VK_CAPITAL);
    for vk in *b"ORLD" { tap(&mut state, vk); }
    let text: Vec<u8> = pump(&mut state).iter().filter(|(message, _)| *message == WM_CHAR).map(|(_, unit)| *unit as u8).collect();
    assert_eq!(text, b"Hello World");
}
