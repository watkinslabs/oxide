use alloc::vec;
use crate::{acl::*, descriptor::*, mode::*, sid, Subject};

fn owner() -> sid::Sid { sid::unix_id(1000) }

#[test]
fn private_file_grants_owner_and_system_only() {
    let sd = mode_to_sd(0o600, &owner(), &sid::domain_users());
    let aces = sd.dacl.unwrap().aces;
    assert_eq!(aces, vec![Ace::allow(0, FILE_ALL_ACCESS, sid::local_system()),
        Ace::allow(0, crate::access::WRITE_DAC | crate::access::WRITE_OWNER | FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
            | FILE_GENERIC_WRITE | crate::access::DELETE | FILE_DELETE_CHILD, owner())]);
    assert_eq!((sd.owner, sd.group, sd.control), (Some(owner()), Some(sid::domain_users()), SE_DACL_PRESENT));
}

#[test]
fn others_rights_and_owner_deny_follow_the_bits() {
    // Others read and write, the owner neither: the owner is denied what others hold.
    let sd = mode_to_sd(0o006, &owner(), &sid::domain_users());
    let aces = sd.dacl.unwrap().aces;
    assert_eq!(aces.len(), 3);
    assert_eq!(aces[1].kind, ACCESS_DENIED_ACE_TYPE);
    assert_eq!(aces[1].mask, (FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | FILE_GENERIC_WRITE | crate::access::DELETE | FILE_DELETE_CHILD) & 0xffff);
    assert_eq!(aces[2].sid, sid::everyone());
    let dir = mode_to_sd(S_IFDIR | 0o755, &owner(), &sid::domain_users());
    assert!(dir.dacl.unwrap().aces.iter().all(|ace| ace.flags == OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE));
}

#[test]
fn dacl_sets_permission_bits() {
    let subject = Subject::from_unix(1000, 1000, &[]);
    let sd = mode_to_sd(0o640, &owner(), &sid::domain_users());
    // Read carries execute, and the owner entry sets owner and group bits.
    assert_eq!(sd_to_mode(&sd, &owner(), &subject), 0o770);
    let world = Descriptor { control: SE_DACL_PRESENT, owner: None, group: None, sacl: None,
        dacl: Some(Acl::new(vec![Ace::allow(0, FILE_GENERIC_READ, sid::everyone())])) };
    assert_eq!(sd_to_mode(&world, &owner(), &subject), 0o444);
    let none = Descriptor { control: 0, owner: None, group: None, sacl: None, dacl: None };
    assert_eq!(sd_to_mode(&none, &owner(), &subject), 0o777);
    let deny_first = Descriptor { control: SE_DACL_PRESENT, owner: None, group: None, sacl: None,
        dacl: Some(Acl::new(vec![Ace::deny(0, FILE_GENERIC_WRITE, sid::everyone()), Ace::allow(0, FILE_ALL_ACCESS, sid::everyone())])) };
    assert_eq!(sd_to_mode(&deny_first, &owner(), &subject), 0o555);
}
