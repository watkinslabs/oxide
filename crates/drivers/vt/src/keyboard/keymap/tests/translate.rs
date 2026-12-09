use alloc::vec::Vec;

use super::super::ioctl::{self, Caps};
use super::super::kbd::KbdState;
use super::super::translate::{keycode, Action, Ctx, Sink};
use super::super::uapi::{k, u, KT_DEAD, NR_KEYS};
use crate::{K_MEDIUMRAW, K_OFF, K_RAW, K_UNICODE, K_XLATE};

const KEY_1: u16 = 2;
const KEY_7: u16 = 8;
const KEY_EQUAL: u16 = 13;
const KEY_E: u16 = 18;
const KEY_O: u16 = 24;
const KEY_LEFTBRACE: u16 = 26;
const KEY_ENTER: u16 = 28;
const KEY_LEFTCTRL: u16 = 29;
const KEY_A: u16 = 30;
const KEY_APOSTROPHE: u16 = 40;
const KEY_LEFTSHIFT: u16 = 42;
const KEY_X: u16 = 45;
const KEY_C: u16 = 46;
const KEY_DOT: u16 = 52;
const KEY_SLASH: u16 = 53;
const KEY_LEFTALT: u16 = 56;
const KEY_SPACE: u16 = 57;
const KEY_CAPSLOCK: u16 = 58;
const KEY_F1: u16 = 59;
const KEY_F2: u16 = 60;
const KEY_F6: u16 = 64;
const KEY_NUMLOCK: u16 = 69;
const KEY_KP8: u16 = 72;
const KEY_KP5: u16 = 76;
const KEY_KP6: u16 = 77;
const KEY_F12: u16 = 88;
const KEY_RIGHTALT: u16 = 100;
const KEY_HOME: u16 = 102;
const KEY_UP: u16 = 103;
const KEY_PAGEUP: u16 = 104;
const KEY_LEFT: u16 = 105;
const KEY_DELETE: u16 = 111;
const KEY_BRL_DOT1: u16 = 0x1f1;
const KEY_BRL_DOT2: u16 = 0x1f2;
const DEAD_ACUTE: u8 = 1;
const ALL: Caps = Caps { perm: true, tty_config: true, sys_resource: true, sys_admin: true };

#[derive(Default)]
struct Out { bytes: Vec<u8>, actions: Vec<Action> }

impl Sink for Out {
    fn put(&mut self, b: u8) { self.bytes.push(b); }
    fn action(&mut self, a: Action) { self.actions.push(a); }
}

struct Kb { st: KbdState, ctx: Ctx, out: Out }

impl Kb {
    fn new() -> Self { Self { st: KbdState::new(), ctx: Ctx::default(), out: Out::default() } }
    fn ev(&mut self, kc: u16, value: i32) { keycode(&mut self.st, &self.ctx, kc, value, &mut self.out); }
    fn down(&mut self, kc: u16) { self.ev(kc, 1); }
    fn up(&mut self, kc: u16) { self.ev(kc, 0); }
    fn tap(&mut self, kc: u16) { self.down(kc); self.up(kc); }
    fn with(&mut self, m: &[u16], kc: u16) { for &x in m { self.down(x); } self.tap(kc); for &x in m { self.up(x); } }
    fn take(&mut self) -> Vec<u8> { core::mem::take(&mut self.out.bytes) }
    fn acts(&mut self) -> Vec<Action> { core::mem::take(&mut self.out.actions) }
    fn mode(&mut self, m: u32) { ioctl::kdskbmode(&mut self.st, 0, m as u64).unwrap(); }
}

#[test]
fn letters_digits_space_enter() {
    let mut kb = Kb::new();
    for kc in [KEY_A, KEY_X, KEY_1, KEY_7, KEY_SPACE, KEY_ENTER] { kb.tap(kc); }
    assert_eq!(kb.take(), b"ax17 \r");
}

#[test]
fn shift_selects_shift_map_and_release_restores() {
    let mut kb = Kb::new();
    kb.with(&[KEY_LEFTSHIFT], KEY_A);
    kb.with(&[KEY_LEFTSHIFT], KEY_1);
    kb.with(&[KEY_LEFTSHIFT], KEY_SLASH);
    kb.with(&[KEY_LEFTSHIFT], KEY_EQUAL);
    kb.tap(KEY_A);
    assert_eq!(kb.take(), b"A!?+a");
    assert_eq!(kb.st.core.shift_state, 0);
}

#[test]
fn capslock_folds_letters_only_and_shift_undoes_it() {
    let mut kb = Kb::new();
    kb.tap(KEY_CAPSLOCK);
    assert_eq!(kb.st.cons[0].ledflagstate, 1 << 2, "caps led flag");
    kb.tap(KEY_A);
    kb.tap(KEY_1);
    kb.with(&[KEY_LEFTSHIFT], KEY_A);
    kb.ev(KEY_CAPSLOCK, 1);
    kb.ev(KEY_CAPSLOCK, 2);
    kb.ev(KEY_CAPSLOCK, 0);
    kb.tap(KEY_A);
    assert_eq!(kb.take(), b"A1aa", "autorepeat does not toggle caps again");
}

#[test]
fn ctrl_produces_control_codes() {
    let mut kb = Kb::new();
    kb.with(&[KEY_LEFTCTRL], KEY_C);
    kb.with(&[KEY_LEFTCTRL], KEY_SPACE);
    kb.with(&[KEY_LEFTCTRL], KEY_LEFTBRACE);
    assert_eq!(kb.take(), [0x03, 0x00, 0x1b]);
}

#[test]
fn alt_is_esc_prefix_or_meta_bit() {
    let mut kb = Kb::new();
    kb.with(&[KEY_LEFTALT], KEY_A);
    assert_eq!(kb.take(), b"\x1ba");
    ioctl::kdskbmeta(&mut kb.st, 0, crate::keyboard::keymap::uapi::K_METABIT as u64).unwrap();
    kb.with(&[KEY_LEFTALT], KEY_A);
    assert_eq!(kb.take(), [b'a' | 0x80]);
}

#[test]
fn altgr_column() {
    let mut kb = Kb::new();
    kb.with(&[KEY_RIGHTALT], KEY_7);
    assert_eq!(kb.take(), b"{");
}

#[test]
fn function_and_editing_keys_use_console_strings() {
    let mut kb = Kb::new();
    kb.tap(KEY_F1);
    kb.tap(KEY_F6);
    kb.tap(KEY_F12);
    kb.tap(KEY_HOME);
    kb.tap(KEY_DELETE);
    assert_eq!(kb.take(), b"\x1b[[A\x1b[17~\x1b[24~\x1b[1~\x1b[3~");
    kb.with(&[KEY_LEFTSHIFT], KEY_F2);
    assert_eq!(kb.take(), b"\x1b[24~", "shift F2 = F12");
}

#[test]
fn cursor_keys_follow_decckm_and_encode_modifiers() {
    let mut kb = Kb::new();
    kb.tap(KEY_UP);
    kb.ctx.app_cursor = true;
    kb.tap(KEY_UP);
    kb.with(&[KEY_LEFTSHIFT], KEY_UP);
    kb.with(&[KEY_LEFTCTRL], KEY_LEFT);
    assert_eq!(kb.take(), b"\x1b[A\x1bOA\x1b[1;2A\x1b[1;5D");
}

#[test]
fn system_keys_raise_console_actions_without_bytes() {
    let mut kb = Kb::new();
    kb.with(&[KEY_LEFTCTRL, KEY_LEFTALT], KEY_F2);
    kb.with(&[KEY_LEFTALT], KEY_F1);
    kb.with(&[KEY_LEFTCTRL, KEY_LEFTALT], KEY_DELETE);
    kb.with(&[KEY_LEFTSHIFT], KEY_PAGEUP);
    kb.with(&[KEY_LEFTALT], KEY_LEFT);
    assert_eq!(kb.take(), b"");
    assert_eq!(kb.acts(), [Action::Console(1), Action::Console(0), Action::Boot, Action::ScrollBack,
                           Action::DecConsole]);
}

#[test]
fn dead_key_composes_from_accent_table() {
    let mut kb = Kb::new();
    ioctl::kdskbent(&mut kb.st, 0, 0, KEY_APOSTROPHE as u8, k(KT_DEAD, DEAD_ACUTE), ALL,
                    alloc::boxed::Box::new([0; NR_KEYS])).unwrap();
    kb.tap(KEY_APOSTROPHE);
    assert_eq!(kb.take(), b"", "dead key alone queues nothing");
    kb.tap(KEY_E);
    kb.tap(KEY_APOSTROPHE);
    kb.tap(KEY_SPACE);
    kb.tap(KEY_APOSTROPHE);
    kb.tap(KEY_X);
    assert_eq!(kb.take(), "é'\'x".as_bytes());
    kb.mode(K_XLATE);
    kb.tap(KEY_APOSTROPHE);
    kb.tap(KEY_E);
    assert_eq!(kb.take(), [0xe9]);
}

#[test]
fn compose_key_takes_next_two_symbols() {
    let mut kb = Kb::new();
    kb.with(&[KEY_LEFTCTRL], KEY_DOT);
    kb.with(&[KEY_LEFTSHIFT], KEY_APOSTROPHE);
    kb.tap(KEY_O);
    assert_eq!(kb.take(), "ö".as_bytes());
}

#[test]
fn keypad_follows_numlock_and_alt_decimal_entry() {
    let mut kb = Kb::new();
    kb.tap(KEY_KP8);
    kb.tap(KEY_KP5);
    kb.tap(KEY_NUMLOCK);
    kb.tap(KEY_KP8);
    assert_eq!(kb.take(), b"\x1b[A\x1b[G8");
    kb.down(KEY_LEFTALT);
    kb.tap(KEY_KP6);
    kb.tap(KEY_KP5);
    assert_eq!(kb.take(), b"");
    kb.up(KEY_LEFTALT);
    assert_eq!(kb.take(), b"A", "Alt+65 on release");
}

#[test]
fn raw_off_and_repeat_modes() {
    let mut kb = Kb::new();
    kb.mode(K_RAW);
    kb.tap(KEY_A);
    assert_eq!(kb.take(), [0x1e, 0x9e]);
    kb.mode(K_MEDIUMRAW);
    kb.tap(KEY_A);
    assert_eq!(kb.take(), [30, 30 | 0x80]);
    kb.mode(K_OFF);
    kb.down(KEY_LEFTSHIFT);
    kb.tap(KEY_A);
    assert_eq!(kb.take(), b"");
    kb.mode(K_UNICODE);
    kb.tap(KEY_A);
    kb.up(KEY_LEFTSHIFT);
    kb.down(KEY_A);
    kb.ev(KEY_A, 2);
    kb.up(KEY_A);
    assert_eq!(kb.take(), b"Aaa", "modifiers tracked in K_OFF; autorepeat repeats");
}

#[test]
fn native_focus_drops_text_but_keeps_system_keys() {
    let mut kb = Kb::new();
    kb.ctx.native_focus = true;
    kb.tap(KEY_A);
    kb.with(&[KEY_LEFTCTRL, KEY_LEFTALT], KEY_F2);
    assert_eq!(kb.take(), b"");
    assert_eq!(kb.acts(), [Action::Console(1)]);
}

#[test]
fn braille_dots_chord_on_release() {
    let mut kb = Kb::new();
    kb.down(KEY_BRL_DOT1);
    kb.down(KEY_BRL_DOT2);
    kb.up(KEY_BRL_DOT1);
    kb.up(KEY_BRL_DOT2);
    assert_eq!(kb.take(), "⠃".as_bytes());
}

#[test]
fn unicode_entry_needs_unicode_mode_to_install() {
    let mut kb = Kb::new();
    let euro = u(0x20ac);
    kb.mode(K_XLATE);
    let spare = || alloc::boxed::Box::new([0; NR_KEYS]);
    assert_eq!(ioctl::kdskbent(&mut kb.st, 0, 0, KEY_E as u8, euro, ALL, spare()), Err(ioctl::KbdErr::Inval));
    kb.mode(K_UNICODE);
    ioctl::kdskbent(&mut kb.st, 0, 0, KEY_E as u8, euro, ALL, spare()).unwrap();
    kb.tap(KEY_E);
    assert_eq!(kb.take(), "€".as_bytes());
}
