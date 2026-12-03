use super::*;

#[test]
fn letters_digits_and_the_main_block_are_their_own_scan_codes() {
    assert_eq!(evdev_x11_scan(38), Some(0x1e));
    assert_eq!(evdev_x11_scan(10), Some(0x02));
    assert_eq!(evdev_x11_scan(62), Some(0x36));
    assert_eq!(evdev_x11_scan(7), None);
    assert_eq!(evdev_x11_scan(8), None);
    assert_eq!(evdev_x11_scan(256), None);
    assert_eq!(evdev_x11_scan(u32::MAX), None);
}

/// Navigation keys, right-hand modifiers and the keypad divide/enter are E0
/// keys; Num Lock is its own plain code and Pause the E1 key.
#[test]
fn extended_keys_carry_their_prefix_page() {
    for (xkey, scan) in [(110, 0x147), (113, 0x14b), (111, 0x148), (114, 0x14d), (116, 0x150), (112, 0x149),
        (117, 0x151), (115, 0x14f), (118, 0x152), (119, 0x153), (105, 0x11d), (108, 0x138), (104, 0x11c), (106, 0x135)] {
        assert_eq!(evdev_x11_scan(xkey), Some(scan));
    }
    assert_eq!(evdev_x11_scan(79), Some(0x47));
    assert_eq!(evdev_x11_scan(77), Some(0x45));
    assert_eq!(evdev_x11_scan(127), Some(0x21d));
    for keycode in 0..=255 { if let Some(scan) = evdev_x11_scan(keycode) { assert_ne!(scan & 0xff, 0); assert!(scan < 0x300); } }
}

#[test]
fn the_wire_word_reports_only_the_previous_state() {
    assert_eq!(key_flags(true, false), 0);
    assert_eq!(key_flags(true, true), KEY_PREVIOUS);
    assert_eq!(key_flags(false, true), KEY_PREVIOUS);
    assert_eq!(lock_bits(true, false, true), LOCK_CAPS | LOCK_SCROLL);
    assert_eq!(lock_bits(false, true, false), LOCK_NUM);
}
