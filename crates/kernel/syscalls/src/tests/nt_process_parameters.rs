use alloc::{vec, vec::Vec};
use super::{decode_utf16, parse_environment};

fn units(text: &str) -> Vec<u16> { text.encode_utf16().collect() }

#[test]
fn utf16_command_line_round_trips() {
    assert_eq!(decode_utf16(&units("notepad.exe \"file one.txt\"")),
        Some("notepad.exe \"file one.txt\"".into()));
}

#[test]
fn environment_requires_double_nul_terminator() {
    assert_eq!(parse_environment(&units("PATH=C:\\Windows\0TEMP=C:\\Temp\0\0")),
        Some(vec!["PATH=C:\\Windows".into(), "TEMP=C:\\Temp".into()]));
    assert_eq!(parse_environment(&units("PATH=C:\\Windows\0")), None);
}

/// Process creation copies the creator's block as it is: a string with no
/// `NAME=` part is carried, not refused. A crashing process's debugger start
/// edits its own block by hand and can leave such strings behind; refusing
/// them failed every debugger start (KI-2108).
#[test]
fn environment_carries_strings_without_a_name_whole() {
    assert_eq!(parse_environment(&units("=\0BROKEN\0A=1\0\0")),
        Some(vec!["=".into(), "BROKEN".into(), "A=1".into()]));
    assert_eq!(parse_environment(&units("=bad\0\0")), Some(vec!["=bad".into()]));
}

/// The block's strings round-trip unchanged, per-drive directories included.
#[test]
fn environment_names_may_begin_with_equals() {
    assert_eq!(parse_environment(&units("=C:=C:\\FOO\\BAR\0PATH=x\0\0")),
        Some(vec!["=C:=C:\\FOO\\BAR".into(), "PATH=x".into()]));
}

#[test]
fn environment_accepts_empty_block() {
    assert_eq!(parse_environment(&[0, 0]), Some(Vec::new()));
}

#[test]
fn environment_rejects_text_that_is_not_utf16() {
    assert_eq!(parse_environment(&[0xd800, 0, 0]), None);
}
