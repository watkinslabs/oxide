use super::*;
use ntsec::{acl::Ace, Subject};

/// No stored descriptor: the self-relative header alone.
#[test]
fn object_without_descriptor_answers_the_empty_descriptor() {
    let bytes = answer(None, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION);
    assert_eq!(bytes, alloc::vec![1, 0, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
}

/// A stored descriptor answers only the asked parts, whole control word.
#[test]
fn stored_descriptor_answers_the_asked_parts() {
    let sd = process_default();
    let owner_only = Descriptor::decode(&answer(Some(&sd), OWNER_SECURITY_INFORMATION)).unwrap();
    assert_eq!(owner_only.owner, Some(sid::administrators()));
    assert!(owner_only.group.is_none() && owner_only.dacl.is_none());
    let all = Descriptor::decode(&answer(Some(&sd), VALID_INFORMATION)).unwrap();
    assert_eq!(all, sd);
}

#[test]
fn token_sets_drop_the_label() {
    assert_eq!(token_set_information(VALID_INFORMATION), VALID_INFORMATION & !LABEL_SECURITY_INFORMATION);
}

#[test]
fn file_set_rewrites_permission_bits() {
    let subject = Subject::from_unix(1000, 1000, &[]);
    let owner = sid::unix_id(1000);
    let world_read = Descriptor { control: SE_DACL_PRESENT, owner: None, group: None, sacl: None,
        dacl: Some(Acl::new(alloc::vec![Ace::allow(0, ntsec::mode::FILE_GENERIC_READ, sid::everyone())])) };
    assert_eq!(file_set(DACL_SECURITY_INFORMATION, &world_read, 0o4755, &owner, &subject), Some(0o4444));
    assert_eq!(file_set(DACL_SECURITY_INFORMATION, &world_read, 0o444, &owner, &subject), None);
    assert_eq!(file_set(GROUP_SECURITY_INFORMATION, &world_read, 0o644, &owner, &subject), None);
    let reported = file_descriptor(0o600, 1000, &sid::domain_users());
    assert_eq!(reported.owner, Some(owner));
}

#[test]
fn set_needs_named_owner_and_group_and_marks_named_acls_present() {
    let bare = Descriptor { control: 0, owner: None, group: None, sacl: None, dacl: None };
    assert_eq!(set_incoming(bare.clone(), OWNER_SECURITY_INFORMATION), Err(SetRefusal::InvalidDescriptor));
    assert_eq!(set_incoming(bare.clone(), GROUP_SECURITY_INFORMATION), Err(SetRefusal::InvalidDescriptor));
    let null_dacl = set_incoming(bare.clone(), DACL_SECURITY_INFORMATION).unwrap();
    assert!(null_dacl.dacl_present() && null_dacl.dacl.is_none());
    assert_eq!(set_incoming(bare, LABEL_SECURITY_INFORMATION).unwrap().control, SE_SACL_PRESENT);
}

#[test]
fn new_object_record_names_the_caller_and_grants_everyone() {
    let sd = Descriptor::decode(&new_object_record(1000, 100)).unwrap();
    assert_eq!((sd.owner, sd.group), (Some(sid::unix_id(1000)), Some(sid::unix_id(100))));
    assert_eq!(sd.dacl.unwrap().aces, alloc::vec![Ace::allow(0, 0x001f_01ff, sid::everyone())]);
}

#[test]
fn server_record_descriptor_reads_each_part_by_its_length() {
    let owner = sid::administrators().to_vec();
    let mut dacl = Vec::new();
    Acl::new(alloc::vec![Ace::allow(0, 1, sid::everyone())]).encode_into(&mut dacl).unwrap();
    let mut bytes = Vec::new();
    for word in [u32::from(SE_DACL_PRESENT), owner.len() as u32, 0, 0, dacl.len() as u32] { bytes.extend_from_slice(&word.to_le_bytes()); }
    bytes.extend_from_slice(&owner); bytes.extend_from_slice(&dacl);
    let sd = server_descriptor(&bytes).unwrap();
    assert_eq!((sd.owner, sd.group), (Some(sid::administrators()), None));
    assert_eq!(sd.dacl.unwrap().aces.len(), 1);
    assert!(server_descriptor(&bytes[..bytes.len() - 1]).is_none(), "a part overrunning the record");
    let mut null_dacl = Vec::new();
    for word in [u32::from(SE_DACL_PRESENT), 0, 0, 0, 0] { null_dacl.extend_from_slice(&word.to_le_bytes()); }
    let sd = server_descriptor(&null_dacl).unwrap();
    assert!(sd.dacl_present() && sd.dacl.is_none());
}
