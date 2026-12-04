use super::*;
use alloc::vec;

fn list(block: &[u8]) -> Vec<&[u8]> { entries(block).expect("well-formed").collect() }

#[test]
fn encode_round_trips_bytes_unchanged() {
    let block = encode([(&b"XDG_RUNTIME_DIR"[..], &b"/run/user/1000"[..]), (b"HOME", b"/home/u"), (b"LANG", b"\xffraw")]).unwrap();
    assert_eq!(block, b"XDG_RUNTIME_DIR=/run/user/1000\0HOME=/home/u\0LANG=\xffraw\0");
    assert_eq!(list(&block), vec![&b"XDG_RUNTIME_DIR=/run/user/1000"[..], b"HOME=/home/u", b"LANG=\xffraw"]);
}

#[test]
fn empty_environment_is_well_formed() {
    assert_eq!(encode(core::iter::empty()).unwrap(), b"");
    assert!(list(b"").is_empty());
}

#[test]
fn malformed_names_and_values_are_refused() {
    assert!(encode([(&b""[..], &b"v"[..])]).is_none());
    assert!(encode([(&b"A=B"[..], &b"v"[..])]).is_none());
    assert!(encode([(&b"A"[..], &b"v\0w"[..])]).is_none());
    assert!(entries(b"A=1").is_none(), "final NUL required");
    assert!(entries(b"A=1\0\0").is_none(), "empty entry");
    assert!(entries(b"NOEQUALS\0").is_none());
    assert!(entries(b"=v\0").is_none(), "empty name");
    assert!(entries(&vec![b'A'; MAX_UNIX_ENVIRONMENT_BYTES + 1]).is_none());
}

#[test]
fn empty_value_is_an_entry() { assert_eq!(list(b"A=\0"), vec![&b"A="[..]]); }

#[test]
fn bootstrap_envp_keeps_host_names_the_windows_block_renames() {
    // The native side reads the host's own XDG_RUNTIME_DIR/HOME/PATH, never
    // their WINE_HOST_ Windows spellings.
    let block = encode([(&b"XDG_RUNTIME_DIR"[..], &b"/run/user/1000"[..]), (b"HOME", b"/home/u"), (b"PATH", b"/usr/bin")]).unwrap();
    let envp = bootstrap_envp(&block, &[(b"OXIDE_PE_ENTRY", b"0x10")]).unwrap();
    assert_eq!(envp, vec![b"XDG_RUNTIME_DIR=/run/user/1000".to_vec(), b"HOME=/home/u".to_vec(), b"PATH=/usr/bin".to_vec(), b"OXIDE_PE_ENTRY=0x10".to_vec()]);
}

#[test]
fn bootstrap_owned_names_replace_inherited_entries() {
    let block = encode([(&b"OXIDE_PE_ENTRY"[..], &b"0xdead"[..]), (b"OXIDE_PE_ENTRYX", b"keep")]).unwrap();
    let envp = bootstrap_envp(&block, &[(b"OXIDE_PE_ENTRY", b"0x10")]).unwrap();
    assert_eq!(envp, vec![b"OXIDE_PE_ENTRYX=keep".to_vec(), b"OXIDE_PE_ENTRY=0x10".to_vec()]);
}

#[test]
fn bootstrap_envp_refuses_a_malformed_block() { assert!(bootstrap_envp(b"A", &[]).is_none()); }
