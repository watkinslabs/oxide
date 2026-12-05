use super::*;

const ONE: Handle = Handle { owner: 0x20, handle: 0x8, access: 0x1f0003, type_index: 8, inherit: true, protect: false };

#[test]
fn the_plain_list_packs_owner_type_flags_value_and_access() {
    let (bytes, len, status) = encode(&[ONE], false, 0x1000, 64);
    assert_eq!((len, status), (32, SUCCESS));
    assert_eq!(&bytes[0..4], &1u32.to_le_bytes());
    assert_eq!(&bytes[8..12], &0x20u32.to_le_bytes());
    assert_eq!((bytes[12], bytes[13]), (8, 0x2), "type index and OBJ_INHERIT");
    assert_eq!(&bytes[14..16], &8u16.to_le_bytes());
    assert_eq!(&bytes[24..28], &0x1f0003u32.to_le_bytes());
}

#[test]
fn the_extended_list_widens_owner_and_value() {
    let (bytes, len, _) = encode(&[ONE], true, 0x1000, 64);
    assert_eq!(len, 56);
    assert_eq!(&bytes[0..8], &1u64.to_le_bytes());
    assert_eq!(&bytes[24..32], &0x20u64.to_le_bytes());
    assert_eq!(&bytes[32..40], &8u64.to_le_bytes());
    assert_eq!(&bytes[46..48], &8u16.to_le_bytes());
    assert_eq!(&bytes[48..52], &0x2u32.to_le_bytes());
}

/// Too small for one entry: a mismatch reporting nothing, before a null
/// buffer is judged; room for some but not all: the length the list needs.
#[test]
fn the_size_ladder_judges_length_before_the_buffer() {
    assert_eq!(encode(&[ONE], false, 0, 31), (Vec::new(), 0, INFO_LENGTH_MISMATCH));
    assert_eq!(encode(&[ONE], false, 0, 32), (Vec::new(), 0, ACCESS_VIOLATION));
    assert_eq!(encode(&[ONE, ONE], false, 0x1000, 32), (Vec::new(), 56, INFO_LENGTH_MISMATCH));
}
