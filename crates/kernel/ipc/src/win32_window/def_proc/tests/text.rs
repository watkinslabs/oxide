use super::*;
use alloc::vec::Vec;

fn wide(text: &str) -> Vec<u16> { text.encode_utf16().collect() }
fn wide_bytes(text: &str) -> Vec<u8> { wide(text).iter().flat_map(|unit| unit.to_le_bytes()).collect() }

#[test]
fn an_ansi_and_a_wide_caller_store_the_same_text() {
    for text in ["PuTTY Configuration", "Caf\u{e9} \u{20ac} \u{65e5}\u{672c}", "\u{1f600}"] {
        assert_eq!(caller_text(text.as_bytes(), true), wide(text), "ansi {text}");
        assert_eq!(caller_text(&wide_bytes(text), false), wide(text), "wide {text}");
    }
}

#[test]
fn an_ansi_string_is_never_read_as_packed_wide_units() {
    // The caption the desktop showed as boxes: byte pairs taken as units.
    let stored = caller_text(b"PuTTY Configuration", true);
    assert_eq!(stored.len(), 19);
    assert_eq!(stored[0], 'P' as u16);
}

#[test]
fn a_null_text_clears_and_a_resource_id_is_refused() {
    assert_eq!(set_text_argument(0), TextArgument::Clear);
    assert_eq!(set_text_argument(1), TextArgument::Resource);
    assert_eq!(set_text_argument(0xffff), TextArgument::Resource);
    assert_eq!(set_text_argument(0x1_0000), TextArgument::String(0x1_0000));
}

#[test]
fn get_text_answers_characters_of_the_callers_kind() {
    let text = wide("a\u{e9}b");
    assert_eq!(get_text_reply(&text, 0, true), None);
    assert_eq!(get_text_reply(&text, 0, false), None);
    assert_eq!(get_text_reply(&text, 16, true), Some(([b'a', 0xc3, 0xa9, b'b', 0].to_vec(), 4)));
    // A character that does not fit whole is left out.
    assert_eq!(get_text_reply(&text, 3, true), Some(([b'a', 0].to_vec(), 1)));
    assert_eq!(get_text_reply(&text, 16, false), Some(([b'a', 0, 0xe9, 0, b'b', 0, 0, 0].to_vec(), 3)));
    assert_eq!(get_text_reply(&text, 2, false), Some(([b'a', 0, 0, 0].to_vec(), 1)));
    assert_eq!(get_text_reply(&[], 1, true), Some(([0].to_vec(), 0)));
}

#[test]
fn text_length_counts_bytes_for_ansi_and_units_for_wide() {
    let text = wide("a\u{e9}\u{1f600}");
    assert_eq!(text_length(&text, false), 4);
    assert_eq!(text_length(&text, true), 1 + 2 + 4);
}
