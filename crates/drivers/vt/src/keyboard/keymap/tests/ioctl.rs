use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use super::super::ioctl::*;
use super::super::kbd::{Diacr, KbdState};
use super::super::uapi::{
    k, u, KB_STRING_LEN, KG_SHIFT, KT_LATIN, KT_LETTER, KT_SHIFT, KT_SPEC, K_ALLOCATED, K_ESCPREFIX,
    K_HOLE, K_METABIT, K_NOSUCHMAP, K_SAK, NR_KEYS,
};
use crate::{K_UNICODE, K_XLATE};

const KEY_A: u8 = 30;
const KEY_B: u8 = 48;
const CTRL_SHIFT_MAP: u8 = 3;
const ALL: Caps = Caps { perm: true, tty_config: true, sys_resource: true, sys_admin: true };

fn spare() -> Box<[u16; NR_KEYS]> { Box::new([0; NR_KEYS]) }
fn set(st: &mut KbdState, t: u8, i: u8, v: u16, c: Caps) -> KbdResult<()> { kdskbent(st, 0, t, i, v, c, spare()) }

#[test]
fn kdgkbent_reports_user_keysyms_holes_and_missing_maps() {
    let st = KbdState::new();
    assert_eq!(kdgkbent(&st, 0, 0, KEY_A), k(KT_LETTER, b'a'));
    assert_eq!(kdgkbent(&st, 0, 0, 0), K_HOLE);
    assert_eq!(kdgkbent(&st, 0, CTRL_SHIFT_MAP, KEY_A), K_HOLE, "unallocated map, index != 0");
    assert_eq!(kdgkbent(&st, 0, CTRL_SHIFT_MAP, 0), K_NOSUCHMAP, "unallocated map, index 0");
}

#[test]
fn kdskbent_permission_ladder() {
    let mut st = KbdState::new();
    let v = k(KT_LATIN, b'z');
    assert_eq!(set(&mut st, 0, KEY_A, v, Caps { perm: false, ..ALL }), Err(KbdErr::Perm));
    assert_eq!(set(&mut st, 0, KEY_A, v, Caps { tty_config: false, ..ALL }), Err(KbdErr::Perm));
    assert_eq!(set(&mut st, 0, KEY_A, K_SAK, Caps { sys_admin: false, ..ALL }), Err(KbdErr::Perm));
    set(&mut st, 0, KEY_A, K_SAK, ALL).unwrap();
    assert_eq!(set(&mut st, 0, KEY_A, v, Caps { sys_admin: false, ..ALL }), Err(KbdErr::Perm), "replacing SAK");
    set(&mut st, 0, KEY_A, K_SAK, Caps { sys_admin: false, ..ALL }).unwrap();
}

#[test]
fn kdskbent_validates_values_then_ignores_index_zero() {
    let mut st = KbdState::new();
    assert_eq!(set(&mut st, 0, KEY_A, k(KT_SPEC, 20), ALL), Err(KbdErr::Inval), "past last fn handler");
    assert_eq!(set(&mut st, 0, KEY_A, k(KT_SHIFT, 9), ALL), Err(KbdErr::Inval));
    st.cons[0].kbdmode = K_XLATE;
    assert_eq!(set(&mut st, 0, KEY_A, u(0x263a), ALL), Err(KbdErr::Inval), "unicode outside K_UNICODE");
    st.cons[0].kbdmode = K_UNICODE;
    set(&mut st, 0, KEY_A, u(0x263a), ALL).unwrap();
    assert_eq!(kdgkbent(&st, 0, 0, KEY_A), u(0x263a));
    st.cons[0].kbdmode = K_XLATE;
    assert_eq!(kdgkbent(&st, 0, 0, KEY_A), K_HOLE, "unicode entry reads as hole outside K_UNICODE");
    set(&mut st, 0, 0, k(KT_LATIN, b'q'), ALL).unwrap();
    assert_eq!(kdgkbent(&st, 0, 0, 0), K_HOLE, "index 0 only validates");
}

#[test]
fn kdskbent_allocates_and_frees_maps() {
    let mut st = KbdState::new();
    set(&mut st, CTRL_SHIFT_MAP, KEY_A, k(KT_LATIN, b'!'), ALL).unwrap();
    assert_eq!(st.tables.keymap_count, 8);
    assert_eq!(kdgkbent(&st, 0, CTRL_SHIFT_MAP, 0), K_ALLOCATED);
    assert_eq!(kdgkbent(&st, 0, CTRL_SHIFT_MAP, KEY_B), K_HOLE);
    assert_eq!(kdgkbent(&st, 0, CTRL_SHIFT_MAP, KEY_A), k(KT_LATIN, b'!'));
    set(&mut st, CTRL_SHIFT_MAP, 0, K_NOSUCHMAP, ALL).unwrap();
    assert_eq!(st.tables.keymap_count, 7);
    assert_eq!(kdgkbent(&st, 0, CTRL_SHIFT_MAP, 0), K_NOSUCHMAP);
    set(&mut st, 1, 0, K_NOSUCHMAP, ALL).unwrap();
    assert!(st.tables.maps[1].is_none());
    assert_eq!(st.tables.keymap_count, 7, "freeing a compiled-in map leaves the count");
    set(&mut st, 0, 0, K_NOSUCHMAP, ALL).unwrap();
    assert!(st.tables.maps[0].is_some(), "the plain map is never freed");
}

#[test]
fn plain_map_modifier_change_recomputes_shift_state() {
    let mut st = KbdState::new();
    st.assign_key(KEY_B as usize, true);
    set(&mut st, 0, KEY_B, k(KT_SHIFT, KG_SHIFT), ALL).unwrap();
    assert_eq!(st.core.shift_state, 1 << KG_SHIFT);
}

#[test]
fn func_strings_read_write_and_ordering() {
    let mut st = KbdState::new();
    let mut buf = [0xaa; KB_STRING_LEN];
    assert_eq!(kdgkbsent(&st, 0, &mut buf), Ok(5));
    assert_eq!(&buf[..5], b"\x1b[[A\0");
    assert_eq!(kdgkbsent(&st, 200, &mut buf), Ok(1), "unset string reads empty");
    assert_eq!(kdskbsent_perm(Caps { tty_config: false, ..ALL }), Err(KbdErr::Perm));
    assert_eq!(kdskbsent_perm(Caps { perm: false, ..ALL }), Err(KbdErr::Perm));
    kdskbsent_set(&mut st, 0, Box::from(&b"hello"[..]));
    assert_eq!(kdgkbsent(&st, 0, &mut buf), Ok(6));
    assert_eq!(&buf[..6], b"hello\0");
}

#[test]
fn accent_table_ioctls() {
    let mut st = KbdState::new();
    let mut v8 = Vec::new();
    kdgkbdiacr(&st, &mut v8);
    assert_eq!(v8.len(), 68);
    assert_eq!(v8[0], [b'`', b'A', 0xc0]);
    assert_eq!(kdskbdiacr_check(false, || panic!("count read before permission")), Err(KbdErr::Perm));
    assert_eq!(kdskbdiacr_check(true, || Err(KbdErr::Fault)), Err(KbdErr::Fault));
    assert_eq!(kdskbdiacr_check(true, || Ok(256)), Err(KbdErr::Inval));
    assert_eq!(kdskbdiacr_check(true, || Ok(255)), Ok(255));
    kdskbdiacr_set(&mut st, vec![Diacr { diacr: b'^' as u32, base: b'e' as u32, result: 0x1ebd }]);
    let mut uc = Vec::new();
    kdgkbdiacruc(&st, &mut uc);
    assert_eq!(uc, [Diacr { diacr: b'^' as u32, base: b'e' as u32, result: 0x1ebd }]);
    v8.clear();
    kdgkbdiacr(&st, &mut v8);
    assert_eq!(v8, [[b'^', b'e', 0xff]], "codepoint without a byte reads as 0xff");
}

#[test]
fn keyboard_mode_and_meta() {
    let mut st = KbdState::new();
    assert_eq!(st.cons[0].kbdmode, K_UNICODE);
    assert_eq!(kdskbmode(&mut st, 0, 5), Err(KbdErr::Inval));
    kdskbmode(&mut st, 0, K_XLATE as u64).unwrap();
    assert_eq!(st.cons[0].kbdmode, K_XLATE);
    assert_eq!(kdgkbmeta(&st, 0), K_ESCPREFIX);
    assert_eq!(kdskbmeta(&mut st, 0, 0), Err(KbdErr::Inval));
    kdskbmeta(&mut st, 0, K_METABIT as u64).unwrap();
    assert_eq!(kdgkbmeta(&st, 0), K_METABIT);
}

#[test]
fn led_flags_and_lights() {
    let mut st = KbdState::new();
    assert_eq!(kdskbled(&mut st, 0, 0x01, false), Err(KbdErr::Perm));
    assert_eq!(kdskbled(&mut st, 0, 0x08, true), Err(KbdErr::Inval));
    kdskbled(&mut st, 0, 0x42, true).unwrap();
    assert_eq!(kdgkbled(&st, 0), 0x42);
    assert_eq!(kdgetled(&st, 0), 0x02, "lights follow flags");
    assert_eq!(kdsetled(&mut st, 0, 0x05, false), Err(KbdErr::Perm));
    kdsetled(&mut st, 0, 0x05, true).unwrap();
    assert_eq!(kdgetled(&st, 0), 0x05, "pinned lights");
    assert_eq!(kdgkbled(&st, 0), 0x42, "flags unchanged");
    kdsetled(&mut st, 0, 0xff, true).unwrap();
    assert_eq!(kdgetled(&st, 0), 0x02, "0xff returns lights to the flags");
}
