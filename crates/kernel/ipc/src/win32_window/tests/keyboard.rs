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

/// Typing faster than the application retrieves: Ctrl+A then "ox". The
/// display's characters must not overtake the key-downs queued before them,
/// or the edit receives "ox" before Ctrl+A selects all and the next
/// character replaces them.
#[test]
fn a_display_character_is_retrieved_only_after_the_input_queued_before_it() {
    const VK_A: u8 = 0x41;
    const VK_O: u8 = 0x4f;
    const WM_CHAR: u32 = 0x0102;
    let (mut state, id) = setup();
    let character = |unit: u16| WinMessage { hwnd: Some(id), message: WM_CHAR, wparam: unit as u64, lparam: 1 };
    key(&mut state, id, VK_LCONTROL, true).unwrap();
    key(&mut state, id, VK_A, true).unwrap();
    state.post_display_char(id, character(0x01)).unwrap();
    key(&mut state, id, VK_A, false).unwrap();
    key(&mut state, id, VK_LCONTROL, false).unwrap();
    key(&mut state, id, VK_O, true).unwrap();
    state.post_display_char(id, character(u16::from(b'o'))).unwrap();
    key(&mut state, id, VK_O, false).unwrap();
    let posted = |state: &mut WindowManager| match state.take_posted_for_thread(11, MessageFilter { hwnd: None, first: 0, last: 0 }) {
        QueueResult::Message(message) => Some(message), _ => None };
    let mut order = Vec::new();
    // The retrieval offers posted messages before input, as GetMessage does.
    loop {
        if let Some(message) = posted(&mut state) { order.push((message.message, message.wparam)); continue; }
        match next(&mut state) { Some(message) => order.push((message.message, message.wparam)), None => break }
    }
    assert_eq!(order, [(WM_KEYDOWN, VK_CONTROL as u64), (WM_KEYDOWN, VK_A as u64), (WM_CHAR, 0x01), (WM_KEYUP, VK_A as u64),
        (WM_KEYUP, VK_CONTROL as u64), (WM_KEYDOWN, VK_O as u64), (WM_CHAR, u64::from(b'o')), (WM_KEYUP, VK_O as u64)]);
}

/// The live retrieval selects through `inspect_retrieval_for_thread`, which
/// prefers a posted entry: a held display character must not be selected
/// there either, or the posted path finds nothing to take and retrieval
/// stalls behind it. Waiting sees the held character as not ready.
#[test]
fn the_live_selection_and_readiness_skip_a_held_display_character() {
    const VK_O: u8 = 0x4f;
    const VK_X: u8 = 0x58;
    const WM_CHAR: u32 = 0x0102;
    let (mut state, id) = setup();
    let character = |unit: u8| WinMessage { hwnd: Some(id), message: WM_CHAR, wparam: unit as u64, lparam: 1 };
    let all = MessageFilter { hwnd: None, first: 0, last: 0 };
    for (vk, unit) in [(VK_O, b'o'), (VK_X, b'x')] {
        key(&mut state, id, vk, true).unwrap();
        state.post_display_char(id, character(unit)).unwrap();
        key(&mut state, id, vk, false).unwrap();
    }
    let mut order = Vec::new();
    while let Ok((selected, message, _)) = state.inspect_retrieval_for_thread(11, all, 0) {
        assert_eq!(state.read_selected_for_thread(11, selected, true), Some(message));
        order.push((message.message, message.wparam));
    }
    assert_eq!(order, [(WM_KEYDOWN, VK_O as u64), (WM_CHAR, u64::from(b'o')), (WM_KEYUP, VK_O as u64),
        (WM_KEYDOWN, VK_X as u64), (WM_CHAR, u64::from(b'x')), (WM_KEYUP, VK_X as u64)]);
    // A character alone behind input the waiter already scanned is not new.
    key(&mut state, id, VK_O, true).unwrap();
    state.post_display_char(id, character(b'o')).unwrap();
    let (scanned, _, _) = state.inspect_retrieval_for_thread(11, all, 0).unwrap();
    assert!(!state.has_message_since(11, all, Some(scanned)), "a held character is not a retrievable message");
    assert!(state.has_message_since(11, all, None));
}
