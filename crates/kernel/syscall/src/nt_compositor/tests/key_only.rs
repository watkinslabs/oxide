use super::*;

fn key(words: [u32; 4]) -> Result<Record, Error> { Record::new(Opcode::Key, 1, 4, words.iter().flat_map(|w| w.to_le_bytes()).collect()) }

/// The display reports keys and never characters: the former text opcode is
/// unassigned, so a record carrying it is refused at the header.
#[test]
fn the_text_opcode_is_unassigned_and_keys_are_the_only_keyboard_record() {
    assert_eq!(Opcode::decode(0x103), Ok(Opcode::Key));
    assert_eq!(Opcode::decode(0x104), Err(Error::Opcode));
    let mut bytes = key([0x1e, 1, 0, 0]).unwrap().encode().unwrap();
    bytes[6..8].copy_from_slice(&0x104u16.to_le_bytes());
    assert_eq!(Header::decode(&bytes[..HEADER_LEN]), Err(Error::Opcode));
}

/// A key names a physical scan code, prefixed for E0/E1 keys; a scan code
/// with no key in it, past the prefix pages, or an unknown lock bit is
/// refused.
#[test]
fn a_key_record_names_one_prefixed_scan_code() {
    assert!(key([0x1e, 1, 0, 0]).is_ok());
    assert!(key([0x138, 0, 0, 0]).is_ok());
    assert!(key([0x21d, 1, 0, 0]).is_ok());
    assert_eq!(key([0x100, 1, 0, 0]).err(), Some(Error::Payload));
    assert_eq!(key([0x300, 1, 0, 0]).err(), Some(Error::Payload));
    assert_eq!(key([0x1e, 2, 0, 0]).err(), Some(Error::Payload));
    assert!(key([0x1e, 1, 0, keymap::LOCKS]).is_ok());
    assert_eq!(key([0x1e, 1, 0, 8]).err(), Some(Error::Payload));
}
