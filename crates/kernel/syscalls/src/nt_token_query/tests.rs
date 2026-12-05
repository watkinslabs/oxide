use super::*;
use sched::nt_object::{NtToken, SECURITY_IMPERSONATION};

fn u32_at(bytes: &[u8], at: usize) -> u32 { u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap()) }
fn u64_at(bytes: &[u8], at: usize) -> u64 { u64::from_ne_bytes(bytes[at..at + 8].try_into().unwrap()) }

/// Every class the reference answers is answered, with its fixed size; an
/// unknown class (and the invented class 0) is not implemented.
#[test]
fn class_table_matches_the_reference_set() {
    for class in [1, 2, 3, 4, 5, 6, 8, 9, 10, 12, 18, 19, 20, 24, 25, 26, 28, 29, 31] { assert!(known(class), "class {class}"); }
    for class in [0, 7, 11, 13, 21, 22, 23, 27, 30, 41, 99] { assert!(!known(class), "class {class}"); }
    assert_eq!(answer(Some(&NtToken::new(1000, 1000)), 0, 0, 64).status, STATUS_NOT_IMPLEMENTED);
    assert_eq!(fixed_length(TOKEN_TYPE), 4);
    assert_eq!(fixed_length(TOKEN_STATISTICS), 56);
    assert_eq!(fixed_length(TOKEN_INTEGRITY_LEVEL), 28);
    assert_eq!(fixed_length(TOKEN_LINKED_TOKEN), 8);
    assert_eq!(fixed_length(TOKEN_USER), 0);
}

/// Platform classes answer without reading a token.
#[test]
fn platform_classes_need_no_token() {
    for class in [24, 25, 26, 29, 31] { assert!(!reads_token(class)); assert_eq!(answer(None, class, 0x1000, 64).status, STATUS_SUCCESS); }
    assert_eq!(answer(None, TOKEN_UI_ACCESS, 0, 4).bytes, 1u32.to_ne_bytes());
    let label = answer(None, TOKEN_INTEGRITY_LEVEL, 0x1000, 28).bytes;
    assert_eq!(u64_at(&label, 0), 0x1010);
    assert_eq!(&label[16..24], &[1, 1, 0, 0, 0, 0, 0, 16]);
    assert_eq!(u32_at(&label, 24), 0x3000);
}

/// Type and level come from the token; a primary token has no level.
#[test]
fn type_and_level_follow_the_token() {
    let primary = NtToken::new(1000, 1000);
    let imp = primary.duplicate(false, SECURITY_IMPERSONATION, &[], &[]).unwrap();
    assert_eq!(answer(Some(&primary), TOKEN_TYPE, 0, 4).bytes, 1u32.to_ne_bytes());
    assert_eq!(answer(Some(&imp), TOKEN_TYPE, 0, 4).bytes, 2u32.to_ne_bytes());
    assert_eq!(answer(Some(&imp), TOKEN_IMPERSONATION_LEVEL, 0, 4).bytes, SECURITY_IMPERSONATION.to_ne_bytes());
    assert_eq!(answer(Some(&primary), TOKEN_IMPERSONATION_LEVEL, 0, 4).status, STATUS_INVALID_PARAMETER);
}

/// Statistics: ids, type, level -1 for primary, counts, modified id.
#[test]
fn statistics_layout() {
    let token = NtToken::new(1000, 1000);
    let bytes = answer(Some(&token), TOKEN_STATISTICS, 0, 56).bytes;
    assert_eq!(bytes.len(), 56);
    assert_eq!(u64_at(&bytes, 0), token.token_id());
    assert_eq!(u64_at(&bytes, 16), 0x7fff_ffff_ffff_ffff);
    assert_eq!(u32_at(&bytes, 24), 1);
    assert_eq!(u32_at(&bytes, 28), u32::MAX);
    assert_eq!(u32_at(&bytes, 40) as usize, token.groups().len());
    assert_eq!(u32_at(&bytes, 44) as usize, token.privileges().len());
    assert_eq!(u64_at(&bytes, 48), token.modified_id());
}

/// Owner and primary group point at the SID that follows the head; a short
/// buffer reports the size it needs.
#[test]
fn owner_and_group_records() {
    let token = NtToken::new(1000, 1001);
    let owner = answer(Some(&token), TOKEN_OWNER, 0x2000, 64);
    assert_eq!(u64_at(&owner.bytes, 0), 0x2008);
    assert_eq!(&owner.bytes[8..], token.owner_sid());
    let group = answer(Some(&token), TOKEN_PRIMARY_GROUP, 0x2000, 64);
    assert_eq!(&group.bytes[8..], ntsec::sid::unix_id(1001).to_vec().as_slice());
    let short = answer(Some(&token), TOKEN_OWNER, 0x2000, 8);
    assert_eq!((short.status, short.required), (STATUS_BUFFER_TOO_SMALL, 8 + token.owner_sid().len() as u32));
}

/// Groups pack SIDs at their real length; logon-SID filters on the logon
/// attribute, so a token with none reports an empty list.
#[test]
fn groups_pack_real_sid_lengths() {
    let token = NtToken::new(1000, 1001);
    let bytes = answer(Some(&token), TOKEN_GROUPS, 0x3000, 4096).bytes;
    let count = u32_at(&bytes, 0) as usize;
    assert_eq!(count, token.groups().len());
    let everyone = token.groups().iter().position(|group| group.sid.subs().len() == 1).expect("a one-sub-authority group");
    let packed: usize = token.groups().iter().map(|group| group.sid.len()).sum();
    assert_eq!(bytes.len(), 8 + count * 16 + packed, "each SID at its real length");
    let first_sid = u64_at(&bytes, 8) - 0x3000;
    assert_eq!(first_sid as usize, 8 + count * 16);
    let _ = everyone;
    let logon = answer(Some(&token), TOKEN_LOGON_SID, 0, 64);
    assert_eq!((logon.status, logon.required), (STATUS_SUCCESS, 8));
}

/// The user SID is the five-sub-authority domain SID, and every group SID
/// is packed at its own length, the 28-byte domain SIDs included.
#[test]
fn user_and_group_sids_keep_their_full_length() {
    let token = NtToken::new(1000, 1001);
    let user = answer(Some(&token), TOKEN_USER, 0x5000, 64);
    assert_eq!(&user.bytes[16..], ntsec::sid::unix_id(1000).to_vec().as_slice());
    assert_eq!(user.required, 16 + 28u32);
    let bytes = answer(Some(&token), TOKEN_GROUPS, 0x3000, 4096).bytes;
    let groups = token.groups();
    let packed: usize = groups.iter().map(|group| group.sid.len()).sum();
    assert_eq!(bytes.len(), 8 + groups.len() * 16 + packed);
    assert!(groups.iter().any(|group| group.sid == ntsec::sid::unix_id(1001)), "the primary group is a domain relative id");
}

/// The default DACL is the identity's, not a null one.
#[test]
fn default_dacl_record_points_at_the_acl() {
    let token = NtToken::new(1000, 1000);
    let answer = answer(Some(&token), TOKEN_DEFAULT_DACL, 0x4000, 256);
    assert_eq!(u64_at(&answer.bytes, 0), 0x4008);
    assert_eq!(ntsec::Acl::decode(&answer.bytes[8..]).unwrap(), ntsec::Subject::from_unix(1000, 1000, &[]).default_dacl);
    token.set_default_dacl(None);
    assert_eq!(super::answer(Some(&token), TOKEN_DEFAULT_DACL, 0x4000, 256).bytes, alloc::vec![0u8; 8]);
}

/// Elevation: a default token holding Administrators is elevated.
#[test]
fn elevation_records() {
    assert_eq!(answer(Some(&NtToken::new(0, 0)), TOKEN_ELEVATION, 0, 4).bytes, 1u32.to_ne_bytes());
    assert_eq!(answer(Some(&NtToken::new(1000, 1000)), TOKEN_ELEVATION, 0, 4).bytes, 0u32.to_ne_bytes());
    assert_eq!(answer(Some(&NtToken::new(1000, 1000)), TOKEN_ELEVATION_TYPE, 0, 4).bytes, 1u32.to_ne_bytes());
    assert_eq!(answer(Some(&NtToken::new(1000, 1000)), TOKEN_LINKED_TOKEN, 0, 8).bytes, alloc::vec![0u8; 8]);
}
