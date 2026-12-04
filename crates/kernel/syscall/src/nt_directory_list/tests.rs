use super::*;
use alloc::string::ToString;

const BASE: u64 = 0x1000;

fn two() -> Vec<(String, String)> {
    vec![("Oileus".to_string(), "Mutant".to_string()), ("Telamon".to_string(), "Mutant".to_string())]
}

/// Name or type string `field` (0 name, 16 type) of record `slot`, read
/// back through the pointer the record carries.
fn text(listing: &Listing, slot: usize, field: usize) -> String {
    let at = slot * RECORD_BYTES + field;
    let length = u16::from_le_bytes([listing.bytes[at], listing.bytes[at + 1]]) as usize;
    let max = u16::from_le_bytes([listing.bytes[at + 2], listing.bytes[at + 3]]) as usize;
    assert_eq!(max, length + 2);
    let pointer = u64::from_le_bytes(listing.bytes[at + 8..at + 16].try_into().unwrap()) - BASE;
    let raw = &listing.bytes[pointer as usize..pointer as usize + length + 2];
    assert_eq!(&raw[length..], &[0, 0], "NUL-terminated");
    String::from_utf16(&raw[..length].chunks(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect::<Vec<_>>()).unwrap()
}

fn terminated(listing: &Listing, slot: usize) -> bool {
    listing.bytes[slot * RECORD_BYTES..(slot + 1) * RECORD_BYTES].iter().all(|byte| *byte == 0)
}

#[test]
fn an_empty_directory_has_no_more_entries_and_keeps_the_context() {
    for single in [true, false] {
        for size in [0, 4096] {
            let listing = list(&[], 0, size, single, BASE);
            assert_eq!((listing.status, listing.context, listing.returned), (STATUS_NO_MORE_ENTRIES, None, RECORD_BYTES as u32));
            assert_eq!(listing.bytes.len(), if size == 0 { 0 } else { RECORD_BYTES }, "terminator cleared when it fits");
        }
    }
}

/// A single-entry query succeeds while entries remain, so a caller loops
/// `while (!NtQueryDirectoryObject(...))` over the directory.
#[test]
fn single_entry_queries_walk_the_directory_one_success_at_a_time() {
    let entries = two();
    let first = list(&entries, 0, 4096, true, BASE);
    assert_eq!((first.status, first.context), (STATUS_SUCCESS, Some(1)));
    assert_eq!((text(&first, 0, 0), text(&first, 0, 16)), ("Oileus".to_string(), "Mutant".to_string()));
    assert!(terminated(&first, 1));
    assert_eq!(first.returned as usize, 2 * RECORD_BYTES + 14 + 14);
    let second = list(&entries, 1, 4096, true, BASE);
    assert_eq!((second.status, second.context, text(&second, 0, 0)), (STATUS_SUCCESS, Some(2), "Telamon".to_string()));
    let end = list(&entries, 2, 4096, true, BASE);
    assert_eq!((end.status, end.context, end.returned), (STATUS_NO_MORE_ENTRIES, None, RECORD_BYTES as u32));
}

#[test]
fn a_single_entry_that_does_not_fit_reports_the_size_it_needs() {
    let entries = two();
    let needed = list(&entries, 0, 4096, true, BASE).returned as usize;
    for size in [0, needed - 1] {
        let listing = list(&entries, 0, size, true, BASE);
        assert_eq!((listing.status, listing.context, listing.returned as usize), (STATUS_BUFFER_TOO_SMALL, None, needed));
    }
}

#[test]
fn a_full_listing_returns_every_entry_and_a_short_buffer_returns_more_entries() {
    let entries = two();
    let all = list(&entries, 0, 4096, false, BASE);
    assert_eq!((all.status, all.context), (STATUS_SUCCESS, Some(2)));
    assert_eq!((text(&all, 0, 0), text(&all, 1, 0), text(&all, 1, 16)), ("Oileus".to_string(), "Telamon".to_string(), "Mutant".to_string()));
    assert!(terminated(&all, 2));
    let short = list(&entries, 0, all.returned as usize - 1, false, BASE);
    assert_eq!((short.status, short.context, text(&short, 0, 0)), (STATUS_MORE_ENTRIES, Some(1), "Oileus".to_string()));
    assert!(short.returned > 0 && short.returned < all.returned);
    assert!(terminated(&short, 1));
    let header = list(&entries, 0, RECORD_BYTES, false, BASE);
    assert_eq!((header.status, header.context, header.returned), (STATUS_MORE_ENTRIES, Some(0), RECORD_BYTES as u32));
    assert!(terminated(&header, 0));
    let none = list(&entries, 0, 0, false, BASE);
    assert_eq!((none.status, none.context, none.bytes.len()), (STATUS_MORE_ENTRIES, Some(0), 0));
}
