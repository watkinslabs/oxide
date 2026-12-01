use super::*;
use alloc::vec;

fn name(text: &str) -> [u8; NAME_BYTES] { let mut key = [0u8; NAME_BYTES]; key[..text.len()].copy_from_slice(text.as_bytes()); key }

#[test]
fn unset_publishes_only_the_err_and_fixme_default() {
    let options = parse(None, "notepad.exe");
    assert!(options.channels.is_empty());
    assert_eq!(options.default, 0b0011);
}

#[test]
fn class_and_channel_specs_follow_the_loader_rules() {
    let options = parse(Some("+relay,warn+heap,-ntdll,trace-heap,bogus+x"), "notepad.exe");
    // Sorted by name; each new entry starts from the default at insertion.
    assert_eq!(options.channels, vec![(name("heap"), 0b0111), (name("ntdll"), 0), (name("relay"), 0xff)]);
    assert_eq!(options.default, 0b0011);
}

#[test]
fn all_changes_the_default_and_process_prefix_matches_the_image_name() {
    let options = parse(Some("-all,warn+all,NOTEPAD.EXE:+seh,other.exe:+relay"), "notepad.exe");
    assert_eq!(options.default, 0b0100);
    assert_eq!(options.channels, vec![(name("seh"), 0xff)]);
}

#[test]
fn a_name_that_does_not_fit_and_an_empty_spec_are_ignored() {
    let options = parse(Some(",+abcdefghijklmno,+"), "a.exe");
    assert!(options.channels.is_empty());
}

#[test]
fn serialized_table_ends_in_the_default_entry_and_keeps_it_when_full() {
    let options = parse(Some("+b,+a"), "a.exe");
    let mut out = [0xaau8; ENTRY_BYTES * 4];
    options.write(&mut out);
    assert_eq!(out[0], 0xff); assert_eq!(&out[1..3], b"a\0");
    assert_eq!(out[16], 0xff); assert_eq!(&out[17..19], b"b\0");
    assert_eq!(out[32], 0b0011); assert!(out[33..48].iter().all(|b| *b == 0));
    let mut small = [0u8; ENTRY_BYTES * 2];
    options.write(&mut small);
    assert_eq!(&small[1..2], b"a"); assert_eq!(small[16], 0b0011);
}
