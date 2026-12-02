//! Stored colour strings: decode, volatile precedence and the set encoding.
use super::*;
use crate::win32_gdi::SystemColorTable;

fn utf16(text: &str) -> Vec<u8> { text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() }

#[test]
fn a_stored_triplet_decodes_to_xrgb() {
    assert_eq!(parse_rgb(&utf16("245 245 245")), Some(0x00f5_f5f5));
    assert_eq!(parse_rgb(&utf16("10 36 106")), Some(0x000a_246a));
    assert_eq!(parse_rgb(&utf16("  1,2;3")), Some(0x0001_0203));
    assert_eq!(parse_rgb(&utf16("1  2 3")), Some(0x0001_0203));
    assert_eq!(parse_rgb(&utf16("0 0 0")), Some(0));
}

#[test]
fn a_short_overlong_or_empty_triplet_decodes_to_nothing() {
    for text in ["", "1", "1 ", "1 2", "1 2 ", "256 0 0", "0 0 999", "-1 0 0", "a b c"] {
        assert_eq!(parse_rgb(&utf16(text)), None, "{text:?}");
    }
}

#[test]
fn the_volatile_value_wins_over_the_persistent_one() {
    let (volatile, persistent) = (utf16("1 2 3"), utf16("4 5 6"));
    assert_eq!(load_value(Some(&volatile), Some(&persistent)), Some(0x0001_0203));
    assert_eq!(load_value(None, Some(&persistent)), Some(0x0004_0506));
    assert_eq!(load_value(Some(&[]), Some(&persistent)), Some(0x0004_0506));
    assert_eq!(load_value(Some(&utf16("bad")), Some(&persistent)), None);
    assert_eq!(load_value(None, None), None);
}

#[test]
fn a_set_value_round_trips_through_its_stored_string() {
    for xrgb in [0, 0x00f5_f5f5, 0x000a_246a, 0x00ff_0009, 0x0064_0a01] {
        assert_eq!(parse_rgb(&format_rgb(xrgb)), Some(xrgb));
    }
    assert_eq!(format_rgb(0x000a_246a), utf16("10 36 106"));
}

#[test]
fn every_role_has_its_stored_name() {
    assert_eq!(value_name(SystemColor::Face), "ButtonFace");
    assert_eq!(value_name(SystemColor::Highlight), "Hilight");
    assert_eq!(value_name(SystemColor::MenuBar), "MenuBar");
    assert_eq!(value_name(SystemColor::InfoBackground), "InfoWindow");
}

#[test]
fn a_load_installs_stored_roles_once_and_never_undoes_a_set() {
    let mut table = SystemColorTable::new();
    table.set(SystemColor::Window, 0x0011_2233);
    let mut stored = [None; SYSTEM_COLOR_COUNT];
    stored[SystemColor::Face as usize] = Some(0x00f5_f5f5);
    stored[SystemColor::Window as usize] = Some(0x0044_5566);
    assert!(!table.is_loaded());
    table.install_loaded(&stored);
    assert!(table.is_loaded());
    assert_eq!(table.value(SystemColor::Face), 0x00f5_f5f5);
    assert_eq!(table.value(SystemColor::Window), 0x0011_2233);
    assert_eq!(table.value(SystemColor::Menu), SystemColor::Menu.color());
    stored[SystemColor::Menu as usize] = Some(0x0001_0101);
    table.install_loaded(&stored);
    assert_eq!(table.value(SystemColor::Menu), SystemColor::Menu.color());
}
