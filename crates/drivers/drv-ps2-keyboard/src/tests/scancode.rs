//! Scancode decoder: translated (set-1) and raw (set-2) streams.

use super::*;

#[test]
fn plain_make_break_is_keycode() {
    let mut decoder = Decoder::new(true);
    // 0x1E = 'a' make → KEY_A (30) pressed; 0x9E = release.
    assert_eq!(decoder.decode_byte(0x1E), Some((30, true)));
    assert_eq!(decoder.decode_byte(0x9E), Some((30, false)));
}

#[test]
fn esc_and_f12_bounds() {
    let mut decoder = Decoder::new(true);
    assert_eq!(decoder.decode_byte(0x01), Some((1, true)));   // KEY_ESC
    assert_eq!(decoder.decode_byte(0x58), Some((88, true)));  // KEY_F12
    assert_eq!(decoder.decode_byte(0x59), None);              // out of base block
}

#[test]
fn extended_arrow_keys() {
    let mut decoder = Decoder::new(true);
    // E0 48 = Up pressed (KEY_UP=103); E0 C8 = Up released.
    assert_eq!(decoder.decode_byte(0xE0), None);
    assert_eq!(decoder.decode_byte(0x48), Some((103, true)));
    assert_eq!(decoder.decode_byte(0xE0), None);
    assert_eq!(decoder.decode_byte(0xC8), Some((103, false)));
}

#[test]
fn extended_right_ctrl() {
    let mut decoder = Decoder::new(true);
    assert_eq!(decoder.decode_byte(0xE0), None);
    assert_eq!(decoder.decode_byte(0x1D), Some((97, true))); // KEY_RIGHTCTRL
}

#[test]
fn replacement_keyboard_does_not_inherit_partial_scancodes() {
    let mut old = Decoder::new(true);
    let mut replacement = Decoder::new(true);
    assert_eq!(old.decode_byte(SCANCODE_EXTENDED), None);
    assert_eq!(replacement.decode_byte(0x1d), Some((29, true)));
    assert_eq!(old.decode_byte(0x1d), Some((97, true)));
}

#[test]
fn ack_and_bat_bytes_drop() {
    let mut decoder = Decoder::new(true);
    assert_eq!(decoder.decode_byte(0xFA), None);
    assert_eq!(decoder.decode_byte(0xAA), None);
}

#[test]
fn pause_e1_sequence_is_one_key_pair() {
    let mut decoder = Decoder::new(true);
    assert_eq!(decoder.decode_byte(0xE1), None);
    assert_eq!(decoder.decode_byte(0x1D), None);
    assert_eq!(decoder.decode_byte(0x45), Some((KEY_PAUSE, true)));
    assert_eq!(decoder.decode_byte(0xE1), None);
    assert_eq!(decoder.decode_byte(0x9D), None);
    assert_eq!(decoder.decode_byte(0xC5), Some((KEY_PAUSE, false)));
}

#[test]
fn translated_left_shift_break_is_not_bat() {
    let mut d = Decoder::new(true);
    assert_eq!(d.decode_byte(0xAA), None); // BAT before any make
    assert_eq!(d.decode_byte(0x2A), Some((42, true))); // KEY_LEFTSHIFT
    assert_eq!(d.decode_byte(0xAA), Some((42, false)));
    assert_eq!(d.decode_byte(0xAA), None); // no make pending → BAT
}

#[test]
fn translated_extended_bytes_skip_protocol_check() {
    let mut d = Decoder::new(true);
    assert_eq!(d.decode_byte(0xE0), None);
    assert_eq!(d.decode_byte(0xFA), None); // E0 FA: unmapped extended break, not ACK
    assert_eq!(d.decode_byte(0x1E), Some((30, true)));
}

#[test]
fn raw_set2_make_break() {
    let mut d = Decoder::new(false);
    assert_eq!(d.decode_byte(0x16), Some((2, true))); // KEY_1
    assert_eq!(d.decode_byte(0xF0), None);
    assert_eq!(d.decode_byte(0x16), Some((2, false)));
    assert_eq!(d.decode_byte(0x1C), Some((30, true))); // KEY_A
    assert_eq!(d.decode_byte(0x15), Some((16, true))); // KEY_Q
    assert_eq!(d.decode_byte(0x1D), Some((17, true))); // KEY_W
    assert_eq!(d.decode_byte(0x83), Some((65, true))); // KEY_F7
    assert_eq!(d.decode_byte(0x12), Some((42, true))); // KEY_LEFTSHIFT
    assert_eq!(d.decode_byte(0xF0), None);
    assert_eq!(d.decode_byte(0x12), Some((42, false)));
}

#[test]
fn raw_set2_extended_and_pause() {
    let mut d = Decoder::new(false);
    assert_eq!(d.decode_byte(0xE0), None);
    assert_eq!(d.decode_byte(0x75), Some((103, true))); // KEY_UP
    for b in [0xE0, 0xF0] { assert_eq!(d.decode_byte(b), None); }
    assert_eq!(d.decode_byte(0x75), Some((103, false)));
    let mut out = [None; 8];
    for (i, b) in [0xE1, 0x14, 0x77, 0xE1, 0xF0, 0x14, 0xF0, 0x77].into_iter().enumerate() { out[i] = d.decode_byte(b); }
    assert_eq!(out, [None, None, Some((KEY_PAUSE, true)), None, None, None, None, Some((KEY_PAUSE, false))]);
}

#[test]
fn raw_protocol_bytes_drop_partial_sequence() {
    let mut d = Decoder::new(false);
    assert_eq!(d.decode_byte(0xF0), None);
    assert_eq!(d.decode_byte(0xFA), None);
    assert_eq!(d.decode_byte(0xAA), None);
    assert_eq!(d.decode_byte(0x1C), Some((30, true))); // release flag was cleared
}
