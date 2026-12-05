//! Registration grammar: every field rule and the order the refusals come in.

use crate::binfmt_misc::entry::{parse_command, parse_register, Command, Match};
use crate::binfmt_misc::uapi::*;
use vfs::VfsError;

fn ok(line: &[u8]) -> crate::binfmt_misc::Parsed { parse_register(line).expect("line must parse") }
fn bad(line: &[u8]) { assert_eq!(parse_register(line), Err(VfsError::Einval), "{:?}", core::str::from_utf8(line)); }

#[test]
fn a_magic_line_names_offset_magic_mask_interpreter_and_flags() {
    let p = ok(b":qemu-arm:M:2:\\x7fELF:\\xff\\xffEL:/usr/bin/qemu-arm:POCF\n");
    assert_eq!(p.name, "qemu-arm");
    assert_eq!(p.matcher, Match::Magic { offset: 2, magic: b"\x7fELF".to_vec(), mask: Some(b"\xff\xffEL".to_vec()) });
    assert_eq!(p.interpreter, b"/usr/bin/qemu-arm");
    assert_eq!(p.flags, MISC_FMT_PRESERVE_ARGV0 | MISC_FMT_OPEN_BINARY | MISC_FMT_CREDENTIALS | MISC_FMT_OPEN_FILE);
}

#[test]
fn an_extension_line_ignores_its_offset_and_mask_fields() {
    let p = ok(b":jar:E:junk:jar:junk:/usr/bin/jexec:\n");
    assert_eq!(p.matcher, Match::Extension(b"jar".to_vec()));
    assert_eq!(p.flags, 0);
}

#[test]
fn the_first_byte_chooses_the_delimiter() {
    let p = ok(b"|win|M||MZ||/bin/wine|");
    assert_eq!(p.name, "win");
    assert_eq!(p.matcher, Match::Magic { offset: 0, magic: b"MZ".to_vec(), mask: None });
}

#[test]
fn credentials_imply_an_open_binary() {
    assert_eq!(ok(b":c:M::MZ::/bin/x:C").flags, MISC_FMT_CREDENTIALS | MISC_FMT_OPEN_BINARY);
}

#[test]
fn length_bounds_are_checked_first() {
    bad(b":a:E::b::");
    let mut long = b":n:M::MZ::/i:".to_vec();
    long.resize(MAX_REGISTER_LENGTH + 1, b'P');
    bad(&long);
}

#[test]
fn a_name_must_be_a_single_nonempty_component() {
    bad(b"::M::MZ::/bin/x:");
    bad(b":.:M::MZ::/bin/x:");
    bad(b":..:M::MZ::/bin/x:");
    bad(b":a/b:M::MZ::/bin/x:");
}

#[test]
fn the_type_is_one_letter_then_a_delimiter() {
    bad(b":n:X::MZ::/bin/x:");
    bad(b":n:MM::MZ::/bin/x:");
}

#[test]
fn the_offset_is_a_nonnegative_decimal() {
    assert_eq!(ok(b":n:M:+3:MZ::/bin/x:").matcher, Match::Magic { offset: 3, magic: b"MZ".to_vec(), mask: None });
    bad(b":n:M:-1:MZ::/bin/x:");
    bad(b":n:M:0x2:MZ::/bin/x:");
    bad(b":n:M:3a:MZ::/bin/x:");
    bad(b":n:M:99999999999:MZ::/bin/x:");
}

#[test]
fn magic_plus_offset_must_fit_the_probe_buffer() {
    let line = alloc::format!(":n:M:{}:MZ::/bin/x:", BINPRM_BUF_SIZE - 2);
    assert!(parse_register(line.as_bytes()).is_ok());
    let line = alloc::format!(":n:M:{}:MZ::/bin/x:", BINPRM_BUF_SIZE - 1);
    bad(line.as_bytes());
}

#[test]
fn an_empty_magic_is_refused_and_an_empty_mask_means_exact() {
    bad(b":n:M:::/bin/xyz:");
    assert_eq!(ok(b":n:M::AB::/bin/x:").matcher, Match::Magic { offset: 0, magic: b"AB".to_vec(), mask: None });
}

#[test]
fn a_mask_must_decode_to_the_magic_length() {
    bad(b":n:M::AB:\\xff:/bin/x:");
}

#[test]
fn a_hex_escape_needs_two_hex_digits_in_the_raw_line() {
    bad(b":n:M::\\x7:/bin/xx:");
    bad(b":n:M::\\xzz::/bin/x:");
    assert_eq!(ok(b":n:M::\\x00\\x01::/bin/x:").matcher,
        Match::Magic { offset: 0, magic: alloc::vec![0, 1], mask: None });
}

#[test]
fn an_escaped_delimiter_is_data() {
    assert_eq!(ok(b":n:M::\\x3aZ::/bin/x:").matcher, Match::Magic { offset: 0, magic: b":Z".to_vec(), mask: None });
}

#[test]
fn a_backslash_not_starting_a_hex_escape_is_kept() {
    assert_eq!(ok(b":n:M::a\\b::/bin/x:").matcher, Match::Magic { offset: 0, magic: b"a\\b".to_vec(), mask: None });
}

#[test]
fn an_extension_is_nonempty_and_has_no_slash() {
    bad(b":n:E:::::/bin/x:");
    bad(b":n:E::a/b::/bin/x:");
}

#[test]
fn the_interpreter_is_nonempty_and_needs_its_closing_delimiter() {
    bad(b":n:M::MZ:::");
    bad(b":n:M::MZ::/bin/x");
    bad(b":n:M::MZ::/bin/x\n");
}

#[test]
fn only_known_flags_then_one_newline_may_follow() {
    bad(b":n:M::MZ::/bin/x:Q");
    bad(b":n:M::MZ::/bin/x:P\n\n");
    assert!(parse_register(b":n:M::MZ::/bin/x:P\n").is_ok());
}

#[test]
fn an_embedded_nul_refuses_the_line() {
    bad(b":n\0m:M::MZ::/bin/x:");
    bad(b":n:M::MZ::/bin\0/x:");
}

#[test]
fn commands_are_zero_one_or_minus_one_with_one_newline() {
    assert_eq!(parse_command(b""), Ok(Command::Empty));
    assert_eq!(parse_command(b"0"), Ok(Command::Disable));
    assert_eq!(parse_command(b"1\n"), Ok(Command::Enable));
    assert_eq!(parse_command(b"-1\n"), Ok(Command::Remove));
    assert_eq!(parse_command(b"-1\n\n"), Err(VfsError::Einval));
    assert_eq!(parse_command(b"2"), Err(VfsError::Einval));
    assert_eq!(parse_command(b"\n"), Err(VfsError::Einval));
}

/// The registration the image ships for Windows binaries, as systemd-binfmt
/// writes each line.
#[test]
fn the_windows_registration_the_image_ships_parses() {
    for (line, magic) in [(&b":windows:M::MZ::/usr/local/bin/windows-exec:\n"[..], &b"MZ"[..]),
        (b":windowsPE:M::PE::/usr/local/bin/windows-exec:\n", b"PE")] {
        let p = ok(line);
        assert_eq!(p.matcher, Match::Magic { offset: 0, magic: magic.to_vec(), mask: None });
        assert_eq!(p.interpreter, b"/usr/local/bin/windows-exec");
        assert_eq!(p.flags, 0);
    }
}

/// A name is any bytes but NUL and `/`, UTF-8 or not; it carries the
/// VFS's byte-preserving name encoding, so the directory entry and a
/// lookup by the same bytes agree.
#[test]
fn a_name_may_be_any_bytes_but_nul_and_slash() {
    let p = ok(b":\xff\xfe-x:M::MZ::/bin/x:");
    assert_eq!(vfs::path_into_bytes(&p.name), b"\xff\xfe-x");
    assert_eq!(p.name, vfs::path_from_bytes(b"\xff\xfe-x"));
    // The delimiter search stops at a NUL, so a name holding one is refused.
    bad(b":ab\0cd:M::MZ::/bin/x:");
    bad(b":\xff/x:M::MZ::/bin/x:");
}
