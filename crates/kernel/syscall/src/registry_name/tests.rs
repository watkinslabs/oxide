use super::*;
use alloc::{vec, vec::Vec};

const LONE_LEAD: u16 = 0xd800;
const LONE_TRAIL: u16 = 0xdc01;

fn table_fnv1a() -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for unit in 0..=u16::MAX {
        for byte in fold_unit(unit).to_le_bytes() { hash ^= u64::from(byte); hash = hash.wrapping_mul(0x0000_0100_0000_01b3); }
    }
    hash
}

#[test]
fn the_fold_map_is_the_nls_lower_case_table() {
    assert_eq!(table_fnv1a(), FOLD_TABLE_FNV1A);
}

#[test]
fn names_fold_unit_by_unit_as_the_casing_table_lowers() {
    assert_eq!(fold_unit(u16::from(b'A')), u16::from(b'a'));
    assert_eq!(fold_unit(0x0400), 0x0450, "Cyrillic capital IE with grave");
    // Characters whose full Unicode lower case differs, kept by the table.
    for kept in [0x0130, 0x01c5, 0x212a, 0x2126, 0x1e9e] { assert_eq!(fold_unit(kept), kept, "{kept:04x}"); }
    for surrogate in [LONE_LEAD, LONE_TRAIL, 0xdbff, 0xdfff] { assert_eq!(fold_unit(surrogate), surrogate); }
    // A supplementary capital is two surrogate units: neither folds.
    let deseret = Name::from("\u{10400}");
    assert_eq!(deseret.fold(), deseret);
}

#[test]
fn every_unit_sequence_round_trips_through_its_one_encoding() {
    let cases: [&[u16]; 6] = [&[], &[0x41], &[LONE_LEAD], &[LONE_TRAIL, LONE_LEAD], &[0xd801, 0xdc37, LONE_LEAD, 0x5c, LONE_TRAIL], &[0xe000, 0xffff, 0x7ff, 0x800]];
    for units in cases {
        let name = Name::from_utf16(units);
        assert_eq!(name.to_utf16(), units);
        assert!(NameStr::from_wtf8(name.as_bytes()).is_some());
    }
    assert_eq!(Name::from_utf16(&[0xd801, 0xdc37]).as_str(), Some("\u{10437}"));
    assert_eq!(Name::from_utf16(&[LONE_LEAD]).as_str(), None);
}

#[test]
fn malformed_and_split_pair_encodings_are_refused() {
    assert!(NameStr::from_wtf8(&[0xed, 0xa0, 0x80, 0xed, 0xb0, 0x80]).is_none(), "a pair has only its four-byte form");
    assert!(NameStr::from_wtf8(&[0xed, 0xa0, 0x80, b'x', 0xed, 0xb0, 0x80]).is_some());
    for bad in [&[0xc0, 0x80][..], &[0xe0, 0x80, 0x80], &[0xf4, 0x90, 0x80, 0x80], &[0x80], &[0xe2, 0x82]] { assert!(NameStr::from_wtf8(bad).is_none(), "{bad:x?}"); }
}

#[test]
fn appending_a_trail_to_a_lead_makes_the_pair() {
    let mut name = Name::from_utf16(&[0x61, 0xd801]);
    name.push(&Name::from_utf16(&[0xdc37, 0x62]));
    assert_eq!(name, Name::from("a\u{10437}b"));
    let mut split = Name::from_utf16(&[0xd801]);
    split.push_separator();
    split.push(&Name::from_utf16(&[0xdc37]));
    assert_eq!(split.to_utf16(), [0xd801, 0x5c, 0xdc37]);
}

#[test]
fn names_split_at_separators_without_losing_surrogates() {
    let name = Name::from_utf16(&[0x61, 0x5c, LONE_LEAD, 0x5c, 0x62]);
    let parts: Vec<Vec<u16>> = name.split_separator().map(NameStr::to_utf16).collect();
    assert_eq!(parts, [vec![0x61], vec![LONE_LEAD], vec![0x62]]);
    let (head, rest) = name.rsplit_once_separator().unwrap();
    assert_eq!((head.unit_count(), rest.to_utf16()), (3, vec![0x62]));
}

#[test]
fn folded_units_order_a_supplementary_character_before_the_private_use_area() {
    // UTF-16 unit order: a lead surrogate (0xd8xx) sorts below 0xe000,
    // where code-point order would put U+10000 last.
    let mut names = [Name::from("\u{e000}"), Name::from("\u{10000}"), Name::from("B"), Name::from("a")];
    names.sort_by_cached_key(|name| name.folded_units());
    assert_eq!(names, [Name::from("a"), Name::from("B"), Name::from("\u{10000}"), Name::from("\u{e000}")]);
}
