use crate::keyboard::keymap::Out;
use crate::keyboard::raw::{emulate_at, emulate_plain, mediumraw};

fn collect(f: impl FnOnce(&mut dyn FnMut(u8))) -> alloc::vec::Vec<u8> {
    let mut v = alloc::vec::Vec::new();
    f(&mut |b| v.push(b));
    v
}

#[test]
fn at_scancodes_for_plain_extended_and_special_keys() {
    assert_eq!(collect(|o| { assert!(emulate_at(30, true, false, &mut |b| o(b))); }), [0x1e]);
    assert_eq!(collect(|o| { assert!(emulate_at(30, false, false, &mut |b| o(b))); }), [0x9e]);
    // KEY_RIGHTCTRL is an 0xe0-prefixed scancode.
    assert_eq!(collect(|o| { assert!(emulate_at(97, true, false, &mut |b| o(b))); }), [0xe0, 0x1d]);
    assert_eq!(collect(|o| { assert!(emulate_at(119, false, false, &mut |b| o(b))); }), [0xe1, 0x9d, 0xc5]);
    assert_eq!(collect(|o| { assert!(emulate_at(99, true, false, &mut |b| o(b))); }), [0xe0, 0x2a, 0xe0, 0x37]);
    assert_eq!(collect(|o| { assert!(emulate_at(99, true, true, &mut |b| o(b))); }), [0x54]);
    assert_eq!(collect(|o| { assert!(emulate_at(122, false, false, &mut |b| o(b))); }), []);
    assert!(!emulate_at(0, true, false, &mut |_| {}));
    assert!(!emulate_at(0x110, true, false, &mut |_| {}));
}

#[test]
fn plain_raw_is_keycode_with_up_flag_below_128() {
    assert_eq!(collect(|o| { assert!(emulate_plain(30, false, false, &mut |b| o(b))); }), [0x9e]);
    assert!(!emulate_plain(128, true, false, &mut |_| {}));
}

#[test]
fn mediumraw_splits_codes_above_127() {
    assert_eq!(collect(|o| mediumraw(30, true, &mut |b| o(b))), [30]);
    assert_eq!(collect(|o| mediumraw(30, false, &mut |b| o(b))), [0x9e]);
    assert_eq!(collect(|o| mediumraw(0x1f1, true, &mut |b| o(b))), [0x00, 0x83, 0xf1]);
    assert_eq!(collect(|o| mediumraw(0x1f1, false, &mut |b| o(b))), [0x80, 0x83, 0xf1]);
}

#[test]
fn xlate_keeps_latin1_and_drops_wider_codepoints() {
    assert_eq!(Out::from_codepoint(0xe9).to_8bit().as_bytes(), [0xe9]);
    assert_eq!(Out::from_codepoint(0x20ac).to_8bit().as_bytes(), []);
    assert_eq!(Out::from_codepoint(0xe9).with_meta().to_8bit().as_bytes(), [0x1b, 0xe9]);
    assert_eq!(Out::seq(b"\x1b[A").to_8bit().as_bytes(), b"\x1b[A");
}
