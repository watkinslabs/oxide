use super::super::defkeymap::{DEFAULT_ACCENTS, DEFAULT_FUNCS, DEFAULT_MAPS, DEFAULT_MAP_IDS};
use super::super::kbd::KbdState;
use super::super::uapi::{u, K_HOLE, NR_KEYS};

const KEY_ESC: usize = 1;
const KEY_2: usize = 3;
const KEY_Q: usize = 16;
const KEY_E: usize = 18;
const KEY_ENTER: usize = 28;
const KEY_A: usize = 30;
const KEY_F1: usize = 59;
const KEY_KP7: usize = 71;
const KEY_KPDOT: usize = 83;
const KEY_UP: usize = 103;
const KEY_PAGEUP: usize = 104;
const KEY_DELETE: usize = 111;

/// Stored entries per column: plain, shift, altgr, ctrl, shift+ctrl, alt, ctrl+alt.
fn row(kc: usize) -> [u16; 7] { core::array::from_fn(|c| DEFAULT_MAPS[c][kc]) }

#[test]
fn seven_default_maps_in_modifier_index_order() {
    assert_eq!(DEFAULT_MAP_IDS, [0, 1, 2, 4, 5, 8, 12]);
    let st = KbdState::new();
    let present: alloc::vec::Vec<usize> = (0..256).filter(|&m| st.tables.maps[m].is_some()).collect();
    assert_eq!(present, DEFAULT_MAP_IDS);
    assert_eq!(st.tables.keymap_count, 7);
}

#[test]
fn letters_carry_case_control_and_meta_forms() {
    assert_eq!(row(KEY_Q), [0xfb71, 0xfb51, 0xfb71, 0xf011, 0xf011, 0xf871, 0xf811]);
    assert_eq!(row(KEY_A), [0xfb61, 0xfb41, 0xf914, 0xf001, 0xf001, 0xf861, 0xf801], "altgr a = Hex_A");
    assert_eq!(row(KEY_E)[2], 0xf918, "altgr e = Hex_E");
}

#[test]
fn symbols_function_keys_and_system_keys() {
    assert_eq!(row(KEY_ESC), [0xf01b, 0xf01b, 0xf200, 0xf200, 0xf200, 0xf81b, 0xf200]);
    assert_eq!(row(KEY_2), [0xf032, 0xf040, 0xf040, 0xf000, 0xf000, 0xf832, 0xf200]);
    assert_eq!(row(KEY_ENTER), [0xf201, 0xf201, 0xf201, 0xf201, 0xf201, 0xf80d, 0xf201]);
    assert_eq!(row(KEY_F1), [0xf100, 0xf10a, 0xf50c, 0xf100, 0xf200, 0xf500, 0xf500]);
    assert_eq!(row(KEY_KP7), [0xf307, 0xf307, 0xf911, 0xf307, 0xf307, 0xf907, 0xf307]);
    assert_eq!(row(KEY_KPDOT)[6], 0xf20c, "ctrl+alt KP_Period = Boot");
    assert_eq!(row(KEY_DELETE)[6], 0xf20c, "ctrl+alt Delete = Boot");
    assert_eq!(row(KEY_UP), [0xf603; 7]);
    assert_eq!(row(KEY_PAGEUP)[1], 0xf20b, "shift PageUp = Scroll_Backward");
    for kc in 120..NR_KEYS { assert_eq!(row(kc), [u(K_HOLE); 7], "keycode {kc}"); }
}

#[test]
fn function_strings_and_compose_table() {
    let f = |n: u8| DEFAULT_FUNCS.iter().find(|e| e.0 == n).map(|e| e.1);
    assert_eq!(f(0), Some(&b"\x1b[[A"[..]));
    assert_eq!(f(5), Some(&b"\x1b[17~"[..]));
    assert_eq!(f(11), Some(&b"\x1b[24~"[..]));
    assert_eq!(f(20), Some(&b"\x1b[1~"[..]));
    assert_eq!(f(29), Some(&b"\x1b[P"[..]));
    assert_eq!(f(27), None, "Help has no string");
    assert_eq!(DEFAULT_ACCENTS.len(), 68);
    assert_eq!(DEFAULT_ACCENTS[0], ('`', 'A', 'À'));
    assert_eq!(DEFAULT_ACCENTS[67], ('i', 'j', 'ÿ'));
}
