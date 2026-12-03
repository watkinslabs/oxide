//! The keyboard half of the compositor event surface: which message one key
//! transition becomes and the lParam it carries. A key is queued alone; its
//! character is made when the application translates the retrieved key.
use super::*;
use super::tests::{deliver, deliver_keys, event, next, state, words};
use super::super::key_message::{KEY_ALT, WM_SYSKEYDOWN, WM_SYSKEYUP};
use gui::kbd_layout::translate::{WM_CHAR, WM_SYSCHAR};

/// TranslateMessage of one retrieved key, posting to the key's own window.
fn translate(state: &mut WindowManager, key: WinMessage) {
    let us = gui::kbd_layout::KbdLayout::us(gui::locale_layout(gui::DEFAULT_LOCALE));
    let translation = gui::kbd_layout::translate(key.message, key.wparam, key.lparam, |vkey, scan| gui::kbd_layout::to_unicode(&us, vkey, scan, &state.keyboard_state(17), &mut 0));
    let Some((message, wparam, lparam)) = translation.posts[0] else { return; };
    let hwnd = key.hwnd.unwrap();
    state.post_to_window(hwnd, WinMessage { hwnd: Some(hwnd), message, wparam, lparam }).unwrap();
}

#[test]
fn key_scan_extended_repeat_and_release_bits_are_preserved() {
    let (mut state, id) = state();
    // An E0 key reports its plain code with the extended bit.
    assert!(deliver(&mut state, &event(Opcode::Key, id, words(&[0x148, 1, KEY_PREVIOUS, 0]))));
    let key = next(&mut state).unwrap();
    assert_eq!(key.message, gui::WM_KEYDOWN);
    assert_eq!(key.wparam, 0x26);
    assert_eq!(key.lparam as u32, 1 | (0x48 << 16) | KEY_EXTENDED | KEY_PREVIOUS);
    assert!(deliver(&mut state, &event(Opcode::Key, id, words(&[0x1e, 0, 0, 0]))));
    let key = next(&mut state).unwrap();
    assert_eq!((key.message, key.wparam), (gui::WM_KEYUP, 0x41));
    assert_eq!(key.lparam as u32, 1 | (0x1e << 16) | KEY_PREVIOUS | KEY_RELEASE);
}

/// The Alt key's own press is a system key and already carries the context
/// bit, which is what puts a bare Alt into menu mode.
#[test]
fn alt_press_and_release_are_system_keys_carrying_the_context_bit() {
    let (mut state, id) = state();
    let mut keys = SysKeyLatch::default();
    assert!(deliver_keys(&mut state, &mut keys, &event(Opcode::Key, id, words(&[0x38, 1, 0, 0]))));
    let key = next(&mut state).unwrap();
    assert_eq!(key.message, WM_SYSKEYDOWN);
    assert_eq!(key.wparam, 0x12);
    assert_eq!(key.lparam as u32 & KEY_ALT, KEY_ALT);
    assert!(deliver_keys(&mut state, &mut keys, &event(Opcode::Key, id, words(&[0x38, 0, 0, 0]))));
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
    assert!(deliver_keys(&mut state, &mut keys, &event(Opcode::Key, id, words(&[0x38, 1, 0, 0]))));
    assert!(deliver_keys(&mut state, &mut keys, &event(Opcode::Key, id, words(&[0x21, 1, 0, 0]))));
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
    assert!(deliver_keys(&mut state, &mut keys, &event(Opcode::Key, id, words(&[0x1e, 1, 0, 0]))));
    assert!(deliver_keys(&mut state, &mut keys, &event(Opcode::Key, id, words(&[0x1e, 0, 0, 0]))));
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
    assert!(deliver_keys(&mut state, &mut keys, &event(Opcode::Key, tab, words(&[0x23, 1, 0, 0]))));
    let key = next(&mut state).unwrap();
    assert_eq!((key.hwnd, key.message), (Some(view), gui::WM_KEYDOWN));
    translate(&mut state, key);
    let character = next(&mut state).unwrap();
    assert_eq!((character.hwnd, character.message, character.wparam), (Some(view), WM_CHAR, b'h' as u64));
}

fn german() -> Layouts {
    use syscall::nt_compositor::keymap::{DeadTrans, Key, Keymap, Layout};
    let de: Layout = include!("../../../../../syscall/src/nt_compositor/tests/fixtures/xkb_de.rs.in");
    Layouts::from_keymap(&Keymap { active: 0, layouts: alloc::vec![de] }, gui::DEFAULT_LOCALE)
}
fn deliver_on(state: &mut WindowManager, keys: &mut SysKeyLatch, event: &Record, layouts: &Layouts) -> bool {
    apply_event(state, keys, &mut crate::nt_window::send::Queue::new(), event, Some(layouts), |_, _, _, _, _, _, _| panic!("unexpected pointer"))
}

/// On a German display the key at the US Y position is Z, and right Alt is
/// the level-three key: it reports Control then Alt, both ordinary key
/// messages, and AltGr+Q translates to `@` through the thread's layout.
#[test]
fn a_german_display_maps_keys_through_its_layout_and_altgr_is_control_alt() {
    const VK_CONTROL: u64 = 0x11;
    const VK_MENU: u64 = 0x12;
    let layouts = german();
    let (mut state, id) = state();
    let mut keys = SysKeyLatch::default();
    assert!(deliver_on(&mut state, &mut keys, &event(Opcode::Key, id, words(&[0x15, 1, 0, 0])), &layouts));
    assert_eq!(next(&mut state).map(|key| key.wparam), Some(b'Z' as u64));
    assert!(deliver_on(&mut state, &mut keys, &event(Opcode::Key, id, words(&[0x138, 1, 0, 0])), &layouts));
    let control = next(&mut state).unwrap();
    assert_eq!((control.message, control.wparam, control.lparam as u32 & 0x01ff_0000), (gui::WM_KEYDOWN, VK_CONTROL, 0x001d_0000));
    let alt = next(&mut state).unwrap();
    assert_eq!((alt.message, alt.wparam, alt.lparam as u32 & 0x01ff_0000), (gui::WM_KEYDOWN, VK_MENU, 0x0138_0000));
    assert!(deliver_on(&mut state, &mut keys, &event(Opcode::Key, id, words(&[0x10, 1, 0, 0])), &layouts));
    let q = next(&mut state).unwrap();
    assert_eq!((q.message, q.wparam), (gui::WM_KEYDOWN, b'Q' as u64));
    let layout = gui::kbd_layout::registry::resolve(Some(&layouts), state.keyboard_layout_or(17, layouts.active()));
    let typed = gui::kbd_layout::translate(q.message, q.wparam, q.lparam, |vkey, scan| gui::kbd_layout::to_unicode(&layout, vkey, scan, &state.keyboard_state(17), &mut 0));
    assert_eq!(typed.posts[0], Some((WM_CHAR, b'@' as u64, q.lparam)));
    // The same keys with no display layout are the US ones.
    let (mut state, id) = super::tests::state();
    assert!(deliver(&mut state, &event(Opcode::Key, id, words(&[0x15, 1, 0, 0]))));
    assert_eq!(next(&mut state).map(|key| key.wparam), Some(b'Y' as u64));
    assert!(deliver(&mut state, &event(Opcode::Key, id, words(&[0x138, 1, 0, 0]))));
    assert_eq!(next(&mut state).map(|key| (key.message, key.wparam)), Some((WM_SYSKEYDOWN, VK_MENU)));
    assert_eq!(next(&mut state), None);
}

/// A lock the display has on and the desktop has not is pressed and released
/// ahead of the key, and Num Lock on makes the keypad its digits.
#[test]
fn display_locks_are_synchronised_ahead_of_the_key_and_select_keypad_digits() {
    use syscall::nt_compositor::keymap::LOCK_NUM;
    const VK_NUMLOCK: u64 = 0x90;
    let (mut state, id) = state();
    assert!(deliver(&mut state, &event(Opcode::Key, id, words(&[0x47, 1, 0, LOCK_NUM]))));
    let press = next(&mut state).unwrap();
    assert_eq!((press.message, press.wparam, press.lparam as u32 & 0x01ff_0000), (gui::WM_KEYDOWN, VK_NUMLOCK, 0x0145_0000));
    assert_eq!(next(&mut state).map(|key| (key.message, key.wparam)), Some((gui::WM_KEYUP, VK_NUMLOCK)));
    assert_eq!(next(&mut state).map(|key| key.wparam), Some(0x67));
    assert_ne!(state.async_keyboard_state()[VK_NUMLOCK as usize] & 1, 0);
    // In line now: the next key is reported alone.
    assert!(deliver(&mut state, &event(Opcode::Key, id, words(&[0x47, 0, 0, LOCK_NUM]))));
    assert_eq!(next(&mut state).map(|key| (key.message, key.wparam)), Some((gui::WM_KEYUP, 0x67)));
    assert_eq!(next(&mut state), None);
}
