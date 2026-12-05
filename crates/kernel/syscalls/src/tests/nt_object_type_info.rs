//! `ObjectTypeInformation` / `ObjectTypesInformation` record layout.

use super::*;

fn word(record: &[u8], at: usize) -> u32 { u32::from_le_bytes(record[at..at + 4].try_into().unwrap()) }

#[test]
fn type_name_is_the_leading_unicode_string() {
    let record = encode(&TypeInfo { name: "Thread", ..TypeInfo::default() }, 0x1000).unwrap();
    assert_eq!(record.len(), OBJECT_TYPE_HEADER_BYTES + 14);
    assert_eq!(u16::from_le_bytes([record[0], record[1]]), 12, "Length");
    assert_eq!(u16::from_le_bytes([record[2], record[3]]), 14, "MaximumLength");
    assert_eq!(u64::from_le_bytes(record[8..16].try_into().unwrap()), 0x1000 + OBJECT_TYPE_HEADER_BYTES as u64, "Buffer");
    let name: Vec<u16> = record[OBJECT_TYPE_HEADER_BYTES..].chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    assert_eq!(name, "Thread\0".encode_utf16().collect::<Vec<u16>>());
}

#[test]
fn an_unnamed_type_is_an_empty_string() {
    let record = encode(&TypeInfo::default(), 0).unwrap();
    assert_eq!((record[0], record[2], record.len()), (0, 2, OBJECT_TYPE_HEADER_BYTES + 2));
}

/// The record carries the type's generic mapping, valid access mask and
/// index (table position plus two), as an access check by type needs.
#[test]
fn an_event_handle_reports_the_event_mapping_and_index() {
    let info = for_handle(sched::nt_object::NtObjectType::Event);
    let record = encode(&info, 0).unwrap();
    let event = &crate::nt_access::EVENT;
    assert_eq!([word(&record, 68), word(&record, 72), word(&record, 76), word(&record, 80)], [event.read, event.write, event.exec, event.all]);
    assert_eq!(word(&record, 84), event.valid);
    assert_eq!(record[90] as usize, sched::nt_object::TYPE_NAMES.iter().position(|name| *name == "Event").unwrap() + 2);
    assert_eq!(for_handle(sched::nt_object::NtObjectType::Device).name, "File", "a device handle is a file open");
}

/// The list reports every type, each record padded to pointer alignment,
/// and a short buffer gets the count and the records that fit.
#[test]
fn the_types_list_reports_every_type_and_its_total() {
    let (full, total) = encode_all(0x10_0000, usize::MAX).unwrap();
    assert_eq!(full.len(), total);
    assert_eq!(word(&full, 0) as usize, sched::nt_object::TYPE_NAMES.len());
    let first = &full[8..];
    assert_eq!(u16::from_le_bytes([first[0], first[1]]) as usize, "Type".len() * 2);
    assert_eq!(u64::from_le_bytes(first[8..16].try_into().unwrap()), 0x10_0000 + 8 + OBJECT_TYPE_HEADER_BYTES as u64);
    // "Type" and its NUL pad to sixteen bytes after the header.
    let first_record = 8 + OBJECT_TYPE_HEADER_BYTES + 16;
    let (short, again) = encode_all(0, first_record - 1).unwrap();
    assert_eq!((short.len(), again), (8, total), "a record that does not fit is left out");
    assert_eq!(encode_all(0, first_record).unwrap().0.len(), first_record);
}
