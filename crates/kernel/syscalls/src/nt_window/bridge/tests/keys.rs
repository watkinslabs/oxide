//! The keyboard half of the compositor event surface: which message one key
//! transition becomes and the lParam it carries. A key is queued alone; its
//! character is made when the application translates the retrieved key.
use super::*;
use super::tests::{deliver, deliver_keys, event, next, state, words};
use super::super::key_message::{KEY_ALT, WM_SYSKEYDOWN, WM_SYSKEYUP};
use gui::kbd_layout::translate::{WM_CHAR, WM_SYSCHAR};

/// TranslateMessage of one retrieved key, posting to the key's own window.
fn translate(state: &mut WindowManager, key: WinMessage) {
    let translation = gui::kbd_layout::translate(key.message, key.wparam, key.lparam, || state.keyboard_state(17));
    let Some((message, wparam, lparam)) = translation.post else { return; };
    let hwnd = key.hwnd.unwrap();
    state.post_to_window(hwnd, WinMessage { hwnd: Some(hwnd), message, wparam, lparam }).unwrap();
}

#[test]
fn key_scan_extended_repeat_and_release_bits_are_preserved() {
    let (mut state, id) = state();
    assert!(deliver(&mut state, &event(Opcode::Key, id, words(&[0x41, 0x1e, 1, KEY_EXTENDED | KEY_PREVIOUS]))));
    let key = next(&mut state).unwrap();
    assert_eq!(key.message, gui::WM_KEYDOWN);
    assert_eq!(key.wparam, 0x41);
    assert_eq!(key.lparam as u32, 1 | (0x1e << 16) | KEY_EXTENDED | KEY_PREVIOUS);
    assert!(deliver(&mut state, &event(Opcode::Key, id, words(&[0x41, 0x1e, 0, 0]))));
    let key = next(&mut state).unwrap();
    assert_eq!(key.message, gui::WM_KEYUP);
    assert_eq!(key.lparam as u32, 1 | (0x1e << 16) | KEY_PREVIOUS | KEY_RELEASE);
}

/// The Alt key's own press is a system key and already carries the context
/// bit, which is what puts a bare Alt into menu mode.
#[test]
fn alt_press_and_release_are_system_keys_carrying_the_context_bit() {
    let (mut state, id) = state();
    let mut keys = SysKeyLatch::default();
    assert!(deliver_keys(&mut state, &mut keys, &event(Opcode::Key, id, words(&[0xa4, 0x38, 1, 0]))));
    let key = next(&mut state).unwrap();
    assert_eq!(key.message, WM_SYSKEYDOWN);
    assert_eq!(key.wparam, 0x12);
    assert_eq!(key.lparam as u32 & KEY_ALT, KEY_ALT);
    assert!(deliver_keys(&mut state, &mut keys, &event(Opcode::Key, id, words(&[0xa4, 0x38, 0, 0]))));
    let key = next(&mut state).unwrap();
    assert_eq!(key.message, WM_SYSKEYUP);
    assert_eq!(key.lparam as u32 & KEY_ALT, 0);
}

/// Alt held with a letter is the system key the menu bar's mnemonic rides on;
/// translating it makes a system character carrying that key's own lParam.
#[test]
fn alt_letter_is_a_system_key_and_translates_to_a_system_character() {
    let (mut state, id) = state();
    let mut keys = SysKeyLatch::default();
    assert!(deliver_keys(&mut state, &mut keys, &event(Opcode::Key, id, words(&[0xa4, 0x38, 1, 0]))));
    assert!(deliver_keys(&mut state, &mut keys, &event(Opcode::Key, id, words(&[0x46, 0x21, 1, 0]))));
    assert_eq!(next(&mut state).unwrap().message, WM_SYSKEYDOWN);
    let letter = next(&mut state).unwrap();
    assert_eq!((letter.message, letter.wparam), (WM_SYSKEYDOWN, 0x46));
    assert_eq!(next(&mut state), None, "the display queues no character of its own");
    translate(&mut state, letter);
    let character = next(&mut state).unwrap();
    assert_eq!((character.message, character.wparam), (WM_SYSCHAR, b'f' as u64));
    assert_eq!(character.lparam, letter.lparam);
    assert_eq!(character.lparam as u32 & KEY_ALT, KEY_ALT);
}

/// One key press is one key-down and, once translated, exactly one character:
/// the display reports no text beside the key (a program that reads both the
/// key-down and WM_CHAR otherwise records the key twice).
#[test]
fn an_ordinary_key_makes_exactly_one_character_when_translated() {
    let (mut state, id) = state();
    let mut keys = SysKeyLatch::default();
    assert!(deliver_keys(&mut state, &mut keys, &event(Opcode::Key, id, words(&[0x41, 0x1e, 1, 0]))));
    assert!(deliver_keys(&mut state, &mut keys, &event(Opcode::Key, id, words(&[0x41, 0x1e, 0, 0]))));
    let key = next(&mut state).unwrap();
    assert_eq!(key.message, gui::WM_KEYDOWN);
    translate(&mut state, key);
    let release = next(&mut state).unwrap();
    assert_eq!(release.message, gui::WM_KEYUP);
    translate(&mut state, release);
    let character = next(&mut state).unwrap();
    assert_eq!((character.message, character.wparam, character.lparam), (WM_CHAR, b'a' as u64, key.lparam));
    assert_eq!(next(&mut state), None, "exactly one character per key press");
}

/// An edit view inside a tab control that the display stacks above it: the
/// key is reported on the tab, reaches the focused view, and its character
/// goes to the view it was retrieved for.
#[test]
fn a_key_reported_on_a_sibling_and_its_character_reach_the_focus() {
    const WS_CHILD: u32 = 0x4000_0000;
    let (mut state, top) = state();
    let view = state.create(17, Some(top), 0).unwrap();
    let tab = state.create(17, Some(top), 0).unwrap();
    for id in [view, tab] { state.set_window_styles(id, WS_CHILD, 0).unwrap(); }
    state.set_focus(17, Some(view)).unwrap();
    while next(&mut state).is_some() {}
    let mut keys = SysKeyLatch::default();
    assert!(deliver_keys(&mut state, &mut keys, &event(Opcode::Key, tab, words(&[0x48, 0x23, 1, 0]))));
    let key = next(&mut state).unwrap();
    assert_eq!((key.hwnd, key.message), (Some(view), gui::WM_KEYDOWN));
    translate(&mut state, key);
    let character = next(&mut state).unwrap();
    assert_eq!((character.hwnd, character.message, character.wparam), (Some(view), WM_CHAR, b'h' as u64));
}
