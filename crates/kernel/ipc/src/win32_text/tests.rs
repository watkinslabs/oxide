use super::{ansi_to_utf16, utf16_to_ansi, utf16_to_ansi_within, REPLACEMENT};
use alloc::vec::Vec;

fn wide(text: &str) -> Vec<u16> { text.encode_utf16().collect() }

#[test]
fn ascii_text_converts_one_byte_per_unit() {
    let units: alloc::vec::Vec<u16> = "&File".encode_utf16().collect();
    assert_eq!(utf16_to_ansi(&units), b"&File".to_vec());
}

#[test]
fn each_scalar_range_takes_its_own_encoded_length() {
    assert_eq!(utf16_to_ansi(&[0x00e9]).len(), 2);
    assert_eq!(utf16_to_ansi(&[0x20ac]).len(), 3);
    assert_eq!(utf16_to_ansi(&[0x0000]), alloc::vec![0]);
}

#[test]
fn a_complete_surrogate_pair_becomes_one_supplementary_scalar() {
    let units: alloc::vec::Vec<u16> = "\u{1f600}".encode_utf16().collect();
    assert_eq!(units.len(), 2);
    assert_eq!(utf16_to_ansi(&units), "\u{1f600}".as_bytes().to_vec());
}

#[test]
fn a_lone_surrogate_encodes_as_its_own_value_rather_than_vanishing() {
    let converted = utf16_to_ansi(&[0xd83d, 0x0041]);
    assert_eq!(converted.len(), 4);
    assert_eq!(converted[3], b'A');
    assert_eq!(utf16_to_ansi(&[0xd83d]).len(), 3);
}

#[test]
fn ansi_text_decodes_to_the_same_wide_string_a_wide_caller_supplies() {
    for text in ["PuTTY Configuration", "caf\u{e9} \u{20ac}5", "\u{1f600} smile", ""] {
        assert_eq!(ansi_to_utf16(text.as_bytes()), wide(text), "{text}");
    }
}

#[test]
fn ansi_bytes_never_pack_into_wide_units() {
    // Two ASCII bytes are two characters, never the one unit their pair spells.
    assert_eq!(ansi_to_utf16(b"Pu"), alloc::vec![0x0050, 0x0075]);
}

#[test]
fn malformed_sequences_each_decode_as_one_replacement() {
    let r = REPLACEMENT;
    // A stray continuation and a lead byte that starts nothing take one byte each.
    assert_eq!(ansi_to_utf16(&[0x80, b'A']), alloc::vec![r, 0x41]);
    assert_eq!(ansi_to_utf16(&[0xc0, 0xaf]), alloc::vec![r, r]);
    assert_eq!(ansi_to_utf16(&[0xf5, 0x80, 0x80, 0x80]), alloc::vec![r, r, r, r]);
    // An encoded surrogate is refused after its first continuation.
    assert_eq!(ansi_to_utf16(&[0xed, 0xa0, 0x80]), alloc::vec![r, r]);
    // An overlong three-byte form is refused the same way.
    assert_eq!(ansi_to_utf16(&[0xe0, 0x80, 0x80]), alloc::vec![r, r]);
    // A broken continuation keeps the byte that broke it.
    assert_eq!(ansi_to_utf16(&[0xe2, b'A', b'B']), alloc::vec![r, 0x41, 0x42]);
    // A truncated sequence takes the rest of the string, whatever it holds.
    assert_eq!(ansi_to_utf16(&[b'x', 0xe2, 0x82]), alloc::vec![0x78, r]);
    assert_eq!(ansi_to_utf16(&[0xe2, b'A']), alloc::vec![r]);
    // Past the last scalar.
    assert_eq!(ansi_to_utf16(&[0xf4, 0x90, 0x80, 0x80]), alloc::vec![r, r, r]);
}

#[test]
fn a_bounded_conversion_keeps_whole_characters_only() {
    let units = wide("a\u{e9}\u{1f600}");
    assert_eq!(utf16_to_ansi_within(&units, 0), b"".to_vec());
    assert_eq!(utf16_to_ansi_within(&units, 2), b"a".to_vec());
    assert_eq!(utf16_to_ansi_within(&units, 3), "a\u{e9}".as_bytes().to_vec());
    assert_eq!(utf16_to_ansi_within(&units, 6), "a\u{e9}".as_bytes().to_vec());
    assert_eq!(utf16_to_ansi_within(&units, 7), "a\u{e9}\u{1f600}".as_bytes().to_vec());
}
