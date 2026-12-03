//! `ObjectTypeInformation` record layout.

use super::*;

#[test]
fn type_name_is_the_leading_unicode_string() {
    let record = encode("Thread", 0x1000).unwrap();
    assert_eq!(record.len(), OBJECT_TYPE_HEADER_BYTES + 14);
    assert_eq!(u16::from_le_bytes([record[0], record[1]]), 12, "Length");
    assert_eq!(u16::from_le_bytes([record[2], record[3]]), 14, "MaximumLength");
    assert_eq!(u64::from_le_bytes(record[8..16].try_into().unwrap()), 0x1000 + OBJECT_TYPE_HEADER_BYTES as u64, "Buffer");
    let name: Vec<u16> = record[OBJECT_TYPE_HEADER_BYTES..].chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    assert_eq!(name, "Thread\0".encode_utf16().collect::<Vec<u16>>());
}

#[test]
fn an_unnamed_type_is_an_empty_string() {
    let record = encode("", 0).unwrap();
    assert_eq!((record[0], record[2], record.len()), (0, 2, OBJECT_TYPE_HEADER_BYTES + 2));
}
