//! A token service reads a BOOLEAN as a byte and a ULONG as a half.

use super::*;

#[test]
fn a_boolean_is_the_low_byte_of_its_slot() {
    assert!(boolean(1));
    assert!(!boolean(0));
    // The slot's upper half carries whatever it held before the caller's
    // byte-wide store; a TRUE spelled that way is still TRUE.
    assert!(boolean(0x7fff_0000_0000_0001));
    assert!(boolean(0xdead_beef_dead_be01));
}

#[test]
fn a_boolean_slot_whose_low_byte_is_zero_is_false() {
    assert!(!boolean(0x0000_0000_0000_0100));
    assert!(!boolean(0xffff_ffff_ffff_ff00));
}

#[test]
fn a_ulong_is_the_low_half_of_its_slot() {
    assert_eq!(ulong(4), 4);
    assert_eq!(ulong(0x7fff_0000_0000_0004), 4);
    assert_eq!(ulong(0xffff_ffff_0000_0000), 0);
    assert_eq!(ulong(0x0000_0000_ffff_ffff), u32::MAX);
}

#[test]
fn a_token_type_is_admitted_by_its_low_half_alone() {
    assert!(duplicate_type_admitted(TOKEN_PRIMARY as u64));
    assert!(duplicate_type_admitted(TOKEN_IMPERSONATION as u64));
    assert!(duplicate_type_admitted(0x1234_5678_0000_0001));
    assert!(!duplicate_type_admitted(0));
    assert!(!duplicate_type_admitted(3));
}

/// The adjust-privileges length is the previous-state buffer's: it bounds
/// how many previous entries fit, never the new state.
#[test]
fn adjust_length_bounds_only_the_previous_state() {
    assert_eq!(previous_capacity(false, 1000), 0);
    assert_eq!(previous_capacity(true, 0), 0);
    assert_eq!(previous_capacity(true, 3), 0);
    assert_eq!(previous_capacity(true, 4), 0);
    assert_eq!(previous_capacity(true, 16), 1);
    assert_eq!(previous_capacity(true, 4 + 12 * 3 + 11), 3);
}

/// An empty default DACL clears it; a malformed one is refused.
#[test]
fn default_dacl_admission() {
    assert!(default_dacl_valid(&[]));
    let mut acl = alloc::vec::Vec::new();
    ntsec::Acl::new(alloc::vec![]).encode_into(&mut acl).unwrap();
    assert!(default_dacl_valid(&acl));
    assert!(!default_dacl_valid(&[9, 0, 8, 0, 0, 0, 0, 0]), "bad revision");
    assert!(!default_dacl_valid(&[2, 0, 64, 0, 1, 0, 0, 0]), "size beyond the bytes");
}
