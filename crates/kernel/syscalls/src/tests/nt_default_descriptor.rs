use super::*;

#[test]
fn descriptor_offsets_and_acl_sizes_are_self_relative() {
    let bytes = descriptor_bytes(OWNER | GROUP | DACL, 1000, 1001);
    assert_eq!(bytes.len(), 80);
    assert_eq!(u16::from_le_bytes([bytes[2], bytes[3]]), SELF_RELATIVE | DACL_PRESENT);
    assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), 20);
    assert_eq!(u32::from_le_bytes(bytes[8..12].try_into().unwrap()), 36);
    assert_eq!(u32::from_le_bytes(bytes[16..20].try_into().unwrap()), 52);
    assert_eq!(u16::from_le_bytes([bytes[54], bytes[55]]), 28);
    assert_eq!(u16::from_le_bytes([bytes[62], bytes[63]]), 20);
}

/// The DACL's one entry grants every right to Everyone (S-1-1-0), not the
/// null SID (S-1-0-0), which no token holds.
#[test]
fn default_dacl_grants_everyone() {
    let acl = ntsec::Acl::decode(&descriptor_bytes(DACL, 1000, 1001)[20..]).expect("acl");
    assert_eq!(acl.aces.len(), 1);
    assert_eq!(acl.aces[0].sid, ntsec::sid::everyone());
    assert_eq!(acl.aces[0].mask, FULL_ACCESS);
    let descriptor = ntsec::Descriptor::decode(&descriptor_bytes(OWNER | GROUP | DACL, 1000, 1001)).expect("descriptor");
    let mapping = ntsec::Mapping { read: 0, write: 0, execute: 0, all: FULL_ACCESS };
    assert!(ntsec::access_check(&descriptor, &ntsec::Subject::from_unix(2000, 2000, &[]), FULL_ACCESS, &mapping).is_ok());
}
