use super::*;

/// The display reports keys and never characters: the former text opcode is
/// unassigned, so a record carrying it is refused at the header.
#[test]
fn the_text_opcode_is_unassigned_and_keys_are_the_only_keyboard_record() {
    assert_eq!(Opcode::decode(0x103), Ok(Opcode::Key));
    assert_eq!(Opcode::decode(0x104), Err(Error::Opcode));
    let mut bytes = Record::new(Opcode::Key, 1, 4, [0x41u32, 0x1e, 1, 0].iter().flat_map(|w| w.to_le_bytes()).collect()).unwrap().encode().unwrap();
    bytes[6..8].copy_from_slice(&0x104u16.to_le_bytes());
    assert_eq!(Header::decode(&bytes[..HEADER_LEN]), Err(Error::Opcode));
}
