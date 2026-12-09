//! AT keyboard connect sequence: exact command stream per CTR XLATE state,
//! and end-to-end keyboard set + controller translation + decoder.

extern crate std;
use std::vec::Vec;
use std::vec;

use super::*;
use crate::scancode::Decoder;
use crate::xlate::{set2_to_set1, SET1_BREAK_BIT, SET2_BREAK};

/// Model keyboard: logs each command transaction, tracks its scancode set.
struct MockKbd { log: Vec<Vec<u8>>, set: u8, id: Option<[u8; 2]> }

impl MockKbd {
    fn new(id: Option<[u8; 2]>) -> Self { Self { log: Vec::new(), set: SET_2, id } }
}

impl Ps2Dev for MockKbd {
    fn command(&mut self, cmd: u8, param: &[u8], resp: &mut [u8]) -> bool {
        let mut tx = vec![cmd];
        tx.extend_from_slice(param);
        self.log.push(tx);
        match cmd {
            KBD_CMD_RESET => { self.set = SET_2; resp[0] = KBD_RET_BAT; }
            KBD_CMD_GETID => match self.id { Some(id) => resp.copy_from_slice(&id), None => return false },
            KBD_CMD_SSCANSET => self.set = param[0],
            _ => {}
        }
        true
    }
}

const MF2: Option<[u8; 2]> = Some([0xAB, 0x83]);
const NCD: Option<[u8; 2]> = Some([0xAC, 0xA1]);

fn seq(rows: &[&[u8]]) -> Vec<Vec<u8>> { rows.iter().map(|r| r.to_vec()).collect() }

#[test]
fn translated_never_selects_a_set() {
    let mut kbd = MockKbd::new(MF2);
    assert_eq!(connect(&mut kbd, true), Some(KbdInfo { id: 0xAB83, set: SET_2 }));
    assert_eq!(kbd.log, seq(&[&[0xFF], &[0xF2], &[0xF5], &[0xED, 0], &[0xF3, 0], &[0xF4]]));
    assert_eq!(kbd.set, SET_2);
}

#[test]
fn untranslated_standard_keyboard_keeps_set_2() {
    let mut kbd = MockKbd::new(MF2);
    assert_eq!(connect(&mut kbd, false), Some(KbdInfo { id: 0xAB83, set: SET_2 }));
    assert_eq!(kbd.log, seq(&[&[0xFF], &[0xF2], &[0xF5], &[0xED, 0], &[0xF3, 0], &[0xF4]]));
}

#[test]
fn untranslated_ncd_keyboard_selects_set_3() {
    let mut kbd = MockKbd::new(NCD);
    assert_eq!(connect(&mut kbd, false), Some(KbdInfo { id: ID_NCD_SUN, set: SET_3 }));
    assert_eq!(kbd.log, seq(&[&[0xFF], &[0xF2], &[0xF5], &[0xF0, 3], &[0xED, 0], &[0xF3, 0], &[0xF4]]));
}

#[test]
fn translated_ncd_keyboard_is_rejected() {
    let mut kbd = MockKbd::new(NCD);
    assert_eq!(connect(&mut kbd, true), None);
    assert_eq!(kbd.log, seq(&[&[0xFF], &[0xF2]]));
}

#[test]
fn getid_failure_falls_back_to_setleds_without_deactivate() {
    let mut kbd = MockKbd::new(None);
    assert_eq!(connect(&mut kbd, true), Some(KbdInfo { id: ID_NO_GETID, set: SET_2 }));
    assert_eq!(kbd.log, seq(&[&[0xFF], &[0xF2], &[0xED, 0], &[0xED, 0], &[0xF3, 0], &[0xF4]]));
}

#[test]
fn non_keyboard_id_is_rejected() {
    let mut kbd = MockKbd::new(Some([0x00, 0x00]));
    assert_eq!(connect(&mut kbd, true), None);
}

/// (KEY_*, set-1 make, set-2 make) — scancode-set tables, independent of `xlate`.
const KEYS: [(u16, u8, u8); 9] = [
    (2, 0x02, 0x16), (3, 0x03, 0x1E), (30, 0x1E, 0x1C), (16, 0x10, 0x15), (17, 0x11, 0x1D),
    (42, 0x2A, 0x12), (57, 0x39, 0x29), (28, 0x1C, 0x5A), (65, 0x41, 0x83),
];

/// Bytes the keyboard sends for one key transition in its current set.
fn emit(set: u8, key: u16, pressed: bool) -> Vec<u8> {
    let &(_, s1, s2) = KEYS.iter().find(|k| k.0 == key).expect("key in table");
    match (set, pressed) {
        (2, true) => vec![s2],
        (2, false) => vec![SET2_BREAK, s2],
        (_, true) => vec![s1],
        (_, false) => vec![s1 | SET1_BREAK_BIT],
    }
}

/// The controller's translation of a byte stream when CTR XLATE is on.
fn controller(translated: bool, bytes: Vec<u8>) -> Vec<u8> {
    if !translated { return bytes; }
    let mut out = Vec::new();
    let mut brk = 0;
    for b in bytes {
        if b == SET2_BREAK { brk = SET1_BREAK_BIT; continue; }
        out.push(set2_to_set1(b).unwrap_or(b) | core::mem::take(&mut brk));
    }
    out
}

/// Connect, then type every key (with shift held around 'a') and decode.
fn type_all(translated: bool) {
    let mut kbd = MockKbd::new(MF2);
    let info = connect(&mut kbd, translated).expect("keyboard");
    assert_eq!(info.set, SET_2);
    let mut want = Vec::new();
    let mut strokes = Vec::new();
    for &(key, _, _) in KEYS.iter() { strokes.push((key, true)); strokes.push((key, false)); }
    strokes.extend([(42, true), (30, true), (30, false), (42, false)]);
    let mut dec = Decoder::new(translated);
    let mut got = Vec::new();
    for (key, pressed) in strokes {
        want.push((key, pressed));
        for b in controller(translated, emit(kbd.set, key, pressed)) {
            if let Some(ev) = dec.decode_byte(b) { got.push(ev); }
        }
    }
    assert_eq!(got, want);
}

#[test]
fn translated_keyboard_types_every_key() { type_all(true); }

#[test]
fn raw_keyboard_types_every_key() { type_all(false); }
