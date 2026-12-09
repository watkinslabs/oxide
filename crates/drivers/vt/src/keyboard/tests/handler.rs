use alloc::vec::Vec;
use sync::{Spinlock, Tty as Class};

use crate::keyboard::keymap::{self, uapi::u, Caps};
use crate::{set_kb_mode, K_MEDIUMRAW, K_OFF, K_RAW, K_UNICODE, K_XLATE};

const KEY_A: u16 = 30;
const KEY_LEFTSHIFT: u16 = 42;
const KEY_CAPSLOCK: u16 = 58;
const KEY_LEFTCTRL: u16 = 29;
const KEY_LEFTALT: u16 = 56;
const KEY_F2: u16 = 60;
const KEY_E_ACUTE: u16 = 18;
const BTN_LEFT: u16 = input::BTN_LEFT;
const PLATFORM_ID: u32 = 0x4b42_0001;
const POINTER_ID: u32 = 0x4b42_0002;

const E_ACUTE: u16 = 0x00e9;
const EURO: u16 = 0x20ac;
const SHIFT_MAP: u8 = 1;
const ALL: Caps = Caps { perm: true, tty_config: true, sys_resource: true, sys_admin: true };

static TTY: Spinlock<Vec<u8>, Class> = Spinlock::new(Vec::new());
fn sink(b: u8) { TTY.lock().push(b); }
fn take() -> Vec<u8> { core::mem::take(&mut *TTY.lock()) }

fn set(bits: &mut [u8], n: u16) { bits[n as usize / 8] |= 1 << (n % 8); }

struct Fixture { kbd: input::DeviceHandle, _vt: sync::Guard<'static, (), crate::DriverLockClass> }

impl Drop for Fixture {
    fn drop(&mut self) {
        input::clear_devices_for_tests();
        input::set_native_key_hook(None);
        input::set_native_key_focus(false);
        keymap::reset_for_tests();
    }
}

fn fixture() -> Fixture {
    let vt = crate::tests::reset();
    // SAFETY: the VT state serial lock is held; init only publishes VT 1 and registers the handler.
    unsafe { crate::init().unwrap(); }
    input::clear_devices_for_tests();
    input::set_native_key_hook(None);
    input::set_native_key_focus(false);
    keymap::reset_for_tests();
    // Unicode keysyms (user form `u(codepoint)`) for one key: plain é, shift €.
    keymap::kdskbent(0, 0, KEY_E_ACUTE as u8, u(E_ACUTE), ALL).unwrap();
    keymap::kdskbent(0, SHIFT_MAP, KEY_E_ACUTE as u8, u(EURO), ALL).unwrap();
    tty::live::set_kbd_sink(sink);
    let _ = take();
    let mut dev = input::VirtioInputDev::empty_platform_boxed(PLATFORM_ID);
    set(&mut dev.ev_bits, input::EV_KEY);
    for key in [KEY_A, KEY_LEFTSHIFT, KEY_CAPSLOCK, KEY_LEFTCTRL, KEY_LEFTALT, KEY_F2, KEY_E_ACUTE] {
        set(&mut dev.key_bits.bits, key);
    }
    let kbd = input::install_and_publish_handle(dev).expect("keyboard installs");
    Fixture { kbd, _vt: vt }
}

fn key(dev: &input::DeviceHandle, code: u16, value: i32) {
    assert!(dev.report(input::EV_KEY, code, value));
    assert!(dev.report(input::EV_SYN, input::SYN_REPORT, 0));
}

fn tap(dev: &input::DeviceHandle, code: u16) { key(dev, code, 1); key(dev, code, 0); }

#[test]
fn text_mode_key_from_input_core_reaches_vt_tty() {
    let f = fixture();
    tap(&f.kbd, KEY_A);
    assert_eq!(take(), b"a");
    key(&f.kbd, KEY_LEFTSHIFT, 1);
    tap(&f.kbd, KEY_A);
    key(&f.kbd, KEY_LEFTSHIFT, 0);
    assert_eq!(take(), b"A");
}

#[test]
fn k_off_queues_nothing_but_tracks_modifiers() {
    let f = fixture();
    set_kb_mode(1, K_OFF).unwrap();
    tap(&f.kbd, KEY_A);
    key(&f.kbd, KEY_LEFTSHIFT, 1);
    assert_eq!(take(), b"");
    set_kb_mode(1, K_UNICODE).unwrap();
    tap(&f.kbd, KEY_A);
    assert_eq!(take(), b"A");
}

#[test]
fn raw_modes_queue_encoded_transitions_only() {
    let f = fixture();
    set_kb_mode(1, K_MEDIUMRAW).unwrap();
    tap(&f.kbd, KEY_A);
    assert_eq!(take(), [30, 30 | 0x80]);
    set_kb_mode(1, K_RAW).unwrap();
    tap(&f.kbd, KEY_A);
    assert_eq!(take(), [0x1e, 0x9e]);
}

#[test]
fn xlate_and_unicode_differ_only_above_ascii() {
    let f = fixture();
    tap(&f.kbd, KEY_E_ACUTE);
    assert_eq!(take(), "é".as_bytes());
    set_kb_mode(1, K_XLATE).unwrap();
    tap(&f.kbd, KEY_E_ACUTE);
    assert_eq!(take(), [0xe9]);
    key(&f.kbd, KEY_LEFTSHIFT, 1);
    tap(&f.kbd, KEY_E_ACUTE);
    assert_eq!(take(), b"");
}

#[test]
fn ctrl_alt_fn_defers_switch_and_queues_no_text() {
    let f = fixture();
    key(&f.kbd, KEY_LEFTCTRL, 1);
    key(&f.kbd, KEY_LEFTALT, 1);
    tap(&f.kbd, KEY_F2);
    key(&f.kbd, KEY_LEFTALT, 0);
    key(&f.kbd, KEY_LEFTCTRL, 0);
    assert_eq!(take(), b"");
    assert_eq!(crate::active(), 1, "switch must not run in the event path");
    assert_eq!(crate::keyboard::console::pending_for_tests().0, 2);
    crate::keyboard::console::callback(0);
    assert_eq!(crate::active(), 2);
}

#[test]
fn capslock_toggles_on_press_not_on_autorepeat() {
    let f = fixture();
    key(&f.kbd, KEY_CAPSLOCK, 1);
    key(&f.kbd, KEY_CAPSLOCK, 2);
    key(&f.kbd, KEY_CAPSLOCK, 0);
    tap(&f.kbd, KEY_A);
    assert_eq!(take(), b"A");
}

#[test]
fn pointer_without_keyboard_keys_is_not_attached() {
    let _f = fixture();
    let mut dev = input::VirtioInputDev::empty_platform_boxed(POINTER_ID);
    set(&mut dev.ev_bits, input::EV_KEY);
    set(&mut dev.key_bits.bits, BTN_LEFT);
    let pointer = input::install_and_publish_handle(dev).expect("pointer installs");
    assert!(!crate::keyboard::kbd_match(&pointer));
    let mut snd = input::VirtioInputDev::empty_platform_boxed(POINTER_ID + 1);
    set(&mut snd.ev_bits, input::EV_SND);
    assert!(crate::keyboard::kbd_match(&snd));
}

fn native(_: u16, _: bool, _: bool) -> bool { true }

#[test]
fn installed_native_sink_without_focus_leaves_text_to_the_tty() {
    let f = fixture();
    input::set_native_key_hook(Some(native));
    tap(&f.kbd, KEY_A);
    assert_eq!(take(), b"a", "an installed sink with no focused NT window takes nothing");
}

#[test]
fn focused_native_window_owns_text_and_releases_it_on_focus_loss() {
    let f = fixture();
    input::set_native_key_hook(Some(native));
    input::set_native_key_focus(true);
    tap(&f.kbd, KEY_A);
    assert_eq!(take(), b"");
    input::set_native_key_focus(false);
    tap(&f.kbd, KEY_A);
    assert_eq!(take(), b"a");
    input::set_native_key_hook(None);
    input::set_native_key_focus(true);
    tap(&f.kbd, KEY_A);
    assert_eq!(take(), b"a", "focus without an installed sink routes nothing to NT");
}
