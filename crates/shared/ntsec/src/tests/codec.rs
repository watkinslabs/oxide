use alloc::vec;
use crate::{acl::*, descriptor::*, sid::{self, Sid}};

/// Root descriptor of the Windows SOFTWARE hive as stored in the hive's
/// security cell: owner Administrators, group Domain Users (S-1-5-21-0-0-0-513
/// in a template hive), protected auto-inherited DACL granting
/// Administrators/LocalSystem full control, CREATOR OWNER full control on
/// subkeys only, and Users read (only the four ACEs current Windows keeps).
fn software_root() -> vec::Vec<u8> {
    let sd = Descriptor { control: SE_DACL_PRESENT | SE_DACL_AUTO_INHERITED | SE_DACL_PROTECTED,
        owner: Some(sid::administrators()), group: Some(Sid::new(5, &[21, 0, 0, 0, 513])), sacl: None,
        dacl: Some(Acl::new(vec![
            Ace::allow(CONTAINER_INHERIT_ACE, 0x000f_003f, sid::administrators()),
            Ace::allow(INHERIT_ONLY_ACE | CONTAINER_INHERIT_ACE, 0x000f_003f, sid::creator_owner()),
            Ace::allow(CONTAINER_INHERIT_ACE, 0x000f_003f, sid::local_system()),
            Ace::allow(CONTAINER_INHERIT_ACE, 0x0002_0019, sid::users()),
        ])) };
    sd.encode().unwrap()
}

#[test]
fn sid_round_trips_and_rejects_bad_revision_and_count() {
    let users = sid::users();
    let bytes = users.to_vec();
    assert_eq!(bytes, [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 2, 0, 0]);
    assert_eq!(Sid::decode(&bytes), Some((users, 16)));
    let mut bad = bytes.clone(); bad[0] = 2; assert_eq!(Sid::decode(&bad), None);
    let mut bad = bytes.clone(); bad[1] = 16; assert_eq!(Sid::decode(&bad), None);
    assert_eq!(Sid::decode(&bytes[..15]), None);
    assert_eq!(sid::everyone().to_vec(), [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
}

#[test]
fn descriptor_header_offsets_follow_relative_layout() {
    let bytes = software_root();
    assert_eq!(&bytes[..4], &[1, 0, 0x04, 0x94]);
    // DACL immediately after the header, owner and group after it.
    assert_eq!(u32::from_le_bytes(bytes[16..20].try_into().unwrap()), 20);
    // Two 16-byte-SID ACEs and two 12-byte-SID ACEs after the ACL header.
    assert_eq!(u16::from_le_bytes([bytes[22], bytes[23]]), 8 + 2 * 24 + 2 * 20);
    let decoded = Descriptor::decode(&bytes).unwrap();
    assert_eq!(decoded.encode().unwrap(), bytes);
    assert_eq!(decoded.dacl.as_ref().unwrap().aces.len(), 4);
}

#[test]
fn descriptor_decode_rejects_absolute_and_out_of_range_components() {
    let mut bytes = software_root();
    bytes[3] &= !0x80; assert_eq!(Descriptor::decode(&bytes), None);
    let mut bytes = software_root();
    let end = bytes.len() as u32; bytes[4..8].copy_from_slice(&end.to_le_bytes()); assert_eq!(Descriptor::decode(&bytes), None);
    let mut bytes = software_root();
    bytes[20 + 2] = 0xff; assert_eq!(Descriptor::decode(&bytes), None, "ACL size past the buffer");
}

#[test]
fn null_dacl_survives_encoding_as_present_without_offset() {
    let sd = Descriptor { control: SE_DACL_PRESENT, owner: Some(sid::users()), group: Some(sid::users()), sacl: None, dacl: None };
    let bytes = sd.encode().unwrap();
    assert_eq!(u32::from_le_bytes(bytes[16..20].try_into().unwrap()), 0);
    let back = Descriptor::decode(&bytes).unwrap();
    assert!(back.dacl_present() && back.dacl.is_none());
}

#[test]
fn select_and_apply_touch_only_the_named_parts() {
    let sd = Descriptor::decode(&software_root()).unwrap();
    let owner_only = sd.select(OWNER_SECURITY_INFORMATION);
    assert_eq!(owner_only.owner, sd.owner);
    // The control word is the descriptor's whole, as the object server answers it.
    assert!(owner_only.group.is_none() && owner_only.dacl.is_none());
    assert_eq!(owner_only.control, sd.control);
    let mut target = sd.clone();
    let replacement = Descriptor { control: SE_DACL_PRESENT, owner: Some(sid::users()), group: None, sacl: None, dacl: Some(Acl::new(vec![])) };
    target.apply(DACL_SECURITY_INFORMATION, &replacement);
    assert_eq!(target.owner, sd.owner);
    assert_eq!(target.control & SE_DACL_PROTECTED, 0);
    assert!(target.dacl.as_ref().unwrap().aces.is_empty());
}

#[test]
fn relative_length_covers_every_component() {
    let bytes = software_root();
    let header: [u8; RELATIVE_HEADER_BYTES] = bytes[..RELATIVE_HEADER_BYTES].try_into().unwrap();
    let length = relative_length(&header, |at, len| bytes.get(at..at + len).map(<[u8]>::to_vec));
    assert_eq!(length, Some(bytes.len()));
}

fn label(level: u32) -> Ace { Ace { kind: SYSTEM_MANDATORY_LABEL_ACE_TYPE, flags: 0, mask: 1, sid: sid::Sid::new(16, &[level]) } }

#[test]
fn stored_descriptor_takes_named_parts_then_old_then_token_defaults() {
    let subject = crate::Subject::from_unix(1000, 1000, &[]);
    let only_dacl = Descriptor { control: SE_DACL_PRESENT, owner: None, group: None, sacl: None, dacl: Some(Acl::new(vec![Ace::allow(0, 1, sid::users())])) };
    let fresh = Descriptor::stored(None, &only_dacl, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION, Some(&subject));
    assert_eq!((fresh.owner.as_ref(), fresh.group.as_ref()), (Some(&subject.owner), Some(&subject.primary_group)));
    assert_eq!(fresh.dacl, only_dacl.dacl);
    assert!(fresh.sacl.is_none() && fresh.control & SE_SACL_PRESENT == 0);
    // An owner set leaves the stored DACL; without a token nothing is defaulted.
    let owner = Descriptor { control: 0, owner: Some(sid::administrators()), group: None, sacl: None, dacl: None };
    let next = Descriptor::stored(Some(&fresh), &owner, OWNER_SECURITY_INFORMATION, None);
    assert_eq!((next.owner, next.dacl), (Some(sid::administrators()), fresh.dacl.clone()));
    // With no DACL stored and none named, the token's default DACL applies.
    let defaulted = Descriptor::stored(None, &owner, OWNER_SECURITY_INFORMATION, Some(&subject));
    assert_eq!(defaulted.dacl, Some(subject.default_dacl.clone()));
    assert!(defaulted.dacl_present());
}

#[test]
fn label_set_replaces_only_label_entries() {
    let audit = Ace { kind: SYSTEM_AUDIT_ACE_TYPE, flags: 0, mask: 1, sid: sid::everyone() };
    let old = Descriptor { control: SE_SACL_PRESENT, owner: Some(sid::users()), group: Some(sid::users()), sacl: Some(Acl::new(vec![audit.clone(), label(0x2000)])), dacl: None };
    let incoming = Descriptor { control: SE_SACL_PRESENT, owner: None, group: None, sacl: Some(Acl::new(vec![label(0x3000), audit.clone()])), dacl: None };
    let stored = Descriptor::stored(Some(&old), &incoming, LABEL_SECURITY_INFORMATION, None);
    assert_eq!(stored.sacl.unwrap().aces, vec![audit, label(0x3000)]);
    let queried = old.select(LABEL_SECURITY_INFORMATION);
    assert_eq!(queried.sacl.unwrap().aces, vec![label(0x2000)]);
}
