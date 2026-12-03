use super::*;
use alloc::vec::Vec;

fn wide(text: &str) -> Vec<u16> { text.encode_utf16().collect() }

#[test]
fn a_title_travels_as_the_utf8_of_the_window_text() {
    for text in ["PuTTY Configuration", "Caf\u{e9} \u{20ac} \u{65e5}\u{672c} \u{1f600}", ""] {
        assert_eq!(encode_title(&wide(text)), text.as_bytes().to_vec(), "{text}");
    }
}

#[test]
fn a_title_is_never_the_raw_bytes_of_its_wide_units() {
    let encoded = encode_title(&wide("Pu"));
    assert_eq!(encoded, b"Pu".to_vec());
    assert!(core::str::from_utf8(&encoded).is_ok());
}

#[test]
fn a_lone_surrogate_becomes_the_replacement_character() {
    assert_eq!(encode_title(&[0x41, 0xd83d, 0x42]), "A\u{fffd}B".as_bytes().to_vec());
}

/// The name ends at the first NUL and an oversized one is cut on a whole
/// character at the bound: text never makes the record unencodable.
#[test]
fn a_title_ends_at_nul_and_is_cut_on_a_whole_character_at_the_bound() {
    assert_eq!(encode_title(&[0x41, 0, 0x42]), b"A".to_vec());
    assert_eq!(encode_title(&alloc::vec![0x41; MAX_TITLE + 1]).len(), MAX_TITLE);
    assert_eq!(encode_title(&alloc::vec![0x41; MAX_TITLE]).len(), MAX_TITLE);
    // Three UTF-8 bytes each: the last whole character within the bound.
    let cut = encode_title(&alloc::vec![0x4e2d; 3304]);
    assert_eq!(cut.len(), MAX_TITLE / 3 * 3);
    assert!(core::str::from_utf8(&cut).is_ok());
}
