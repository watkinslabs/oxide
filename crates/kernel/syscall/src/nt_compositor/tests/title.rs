use super::*;
use alloc::vec::Vec;

fn wide(text: &str) -> Vec<u16> { text.encode_utf16().collect() }

#[test]
fn a_title_travels_as_the_utf8_of_the_window_text() {
    for text in ["PuTTY Configuration", "Caf\u{e9} \u{20ac} \u{65e5}\u{672c} \u{1f600}", ""] {
        assert_eq!(encode_title(&wide(text)), Some(text.as_bytes().to_vec()), "{text}");
    }
}

#[test]
fn a_title_is_never_the_raw_bytes_of_its_wide_units() {
    let encoded = encode_title(&wide("Pu")).unwrap();
    assert_eq!(encoded, b"Pu".to_vec());
    assert!(core::str::from_utf8(&encoded).is_ok());
}

#[test]
fn a_lone_surrogate_becomes_the_replacement_character() {
    assert_eq!(encode_title(&[0x41, 0xd83d, 0x42]), Some("A\u{fffd}B".as_bytes().to_vec()));
}

#[test]
fn an_oversized_or_nul_bearing_title_is_refused() {
    assert_eq!(encode_title(&[0x41, 0, 0x42]), None);
    assert_eq!(encode_title(&alloc::vec![0x41; MAX_TITLE + 1]), None);
    assert_eq!(encode_title(&alloc::vec![0x41; MAX_TITLE]).map(|t| t.len()), Some(MAX_TITLE));
}
