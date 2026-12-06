//! The access-check argument ladder, in the order a caller can observe.

use super::*;

const RELATIVE: Option<[u8; 4]> = Some([1, 0, 0x04, 0x80]);
const ABSOLUTE: Option<[u8; 4]> = Some([1, 0, 0x04, 0x00]);

fn complete() -> Args {
    Args { descriptor: 0x1000, token: 0x40, desired_access: 0x0002_0000, mapping: 0x2000,
        privileges: 0x3000, return_length: 0x4000, granted: 0x5000, access_status: 0x6000 }
}

#[test]
fn a_complete_call_is_not_refused_at_the_argument_boundary() {
    assert_eq!(refusal(complete(), RELATIVE), None);
}

#[test]
fn the_privilege_set_and_its_length_are_refused_before_anything_else() {
    let mut args = complete();
    args.privileges = 0;
    args.token = 0;
    assert_eq!(refusal(args, None), Some(STATUS_ACCESS_VIOLATION));
    let mut args = complete();
    args.return_length = 0;
    assert_eq!(refusal(args, RELATIVE), Some(STATUS_ACCESS_VIOLATION));
}

#[test]
fn an_unreadable_descriptor_is_refused_before_the_token_handle() {
    let mut args = complete();
    args.token = 0;
    assert_eq!(refusal(args, None), Some(STATUS_ACCESS_VIOLATION));
}

#[test]
fn an_absent_descriptor_answers_for_the_descriptor_not_the_handle() {
    let mut args = complete();
    args.descriptor = 0;
    assert_eq!(refusal(args, None), Some(STATUS_ACCESS_VIOLATION));
}

#[test]
fn a_token_argument_naming_no_object_answers_for_the_handle() {
    let mut args = complete();
    args.token = 0;
    assert_eq!(refusal(args, RELATIVE), Some(STATUS_INVALID_HANDLE));
}

#[test]
fn the_result_words_are_refused_after_the_handle() {
    let mut args = complete();
    args.granted = 0;
    assert_eq!(refusal(args, RELATIVE), Some(STATUS_ACCESS_VIOLATION));
    let mut args = complete();
    args.access_status = 0;
    assert_eq!(refusal(args, RELATIVE), Some(STATUS_ACCESS_VIOLATION));
}

#[test]
fn each_word_is_read_at_its_declared_position() {
    let record = args([1, 2, 3, 4, 5, 6], [7, 8]);
    assert_eq!(record.descriptor, 1);
    assert_eq!(record.token, 2);
    assert_eq!(record.desired_access, 3);
    assert_eq!(record.mapping, 4);
    assert_eq!(record.privileges, 5);
    assert_eq!(record.return_length, 6);
    assert_eq!(record.granted, 7);
    assert_eq!(record.access_status, 8);
}

#[test]
fn the_access_mask_is_the_low_half_of_its_slot() {
    let record = args([0, 0, 0x7fff_0000_0002_0000, 0, 0, 0], [0, 0]);
    assert_eq!(record.desired_access, 0x0002_0000);
}

/// A primary token cannot check access; an anonymous impersonation token
/// cannot either; identification and above can.
#[test]
fn access_check_needs_a_non_anonymous_impersonation_token() {
    use sched::nt_object::TokenKind;
    assert_eq!(token_kind(TokenKind::Primary), Err(STATUS_NO_IMPERSONATION_TOKEN));
    assert_eq!(token_kind(TokenKind::Impersonation(0)), Err(STATUS_BAD_IMPERSONATION_LEVEL));
    for level in 1..=3 { assert_eq!(token_kind(TokenKind::Impersonation(level)), Ok(())); }
}

/// Generic rights refuse the call; a descriptor missing owner or group is
/// an invalid descriptor.
#[test]
fn refused_checks_answer_their_status() {
    assert_eq!(refusal_status(ntsec::Refusal::GenericNotMapped), 0xc000_00e6);
    assert_eq!(refusal_status(ntsec::Refusal::InvalidDescriptor), 0xc000_0079);
}

/// The privilege set reports the entries the check used and is never
/// reported shorter than a one-entry set.
#[test]
fn privilege_set_reports_used_entries_at_least_one_entry_long() {
    assert_eq!(privilege_record(None), alloc::vec::Vec::<u8>::new());
    assert_eq!(privilege_set_length(0), 20);
    let used = privilege_record(Some((8, 0x8000_0002)));
    assert_eq!(used.len(), PRIVILEGE_ENTRY_BYTES);
    assert_eq!(privilege_set_length(used.len()), 20);
    assert_eq!(privilege_set_length(2 * PRIVILEGE_ENTRY_BYTES), 32);
}

/// A descriptor in absolute form is admitted as one in self-relative form is;
/// a wrong revision is refused as such, after the privilege set and before
/// the token handle.
#[test]
fn an_absolute_descriptor_is_admitted_and_a_wrong_revision_is_named() {
    assert_eq!(refusal(complete(), ABSOLUTE), None);
    let mut args = complete();
    args.token = 0;
    assert_eq!(refusal(args, Some([2, 0, 0x04, 0x80])), Some(STATUS_UNKNOWN_REVISION));
    args.privileges = 0;
    assert_eq!(refusal(args, Some([2, 0, 0x04, 0x80])), Some(STATUS_ACCESS_VIOLATION));
}
