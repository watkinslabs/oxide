use alloc::vec;
use crate::{access::*, acl::*, descriptor::*, inherit::{assign, AssignError}, sid, Subject};

fn parent(aces: vec::Vec<Ace>) -> Descriptor {
    Descriptor { control: SE_DACL_PRESENT | SE_DACL_PROTECTED, owner: Some(sid::administrators()), group: Some(sid::local_system()), sacl: None, dacl: Some(Acl::new(aces)) }
}
fn user() -> Subject { Subject::from_unix(1000, 100, &[]) }

/// ACE inheritance rules (Microsoft Learn, "ACE Inheritance Rules"): CI
/// reaches a container child as an effective, still-inheritable ACE; OI-only
/// reaches it inherit-only; NP stops after one generation; no flag reaches
/// nothing.
#[test]
fn container_child_receives_flags_per_inheritance_rules() {
    let p = parent(vec![
        Ace::allow(CONTAINER_INHERIT_ACE, KEY_READ, sid::users()),
        Ace::allow(OBJECT_INHERIT_ACE, KEY_READ, sid::interactive()),
        Ace::allow(CONTAINER_INHERIT_ACE | NO_PROPAGATE_INHERIT_ACE, KEY_WRITE, sid::everyone()),
        Ace::allow(0, KEY_ALL_ACCESS, sid::administrators()),
    ]);
    let child = assign(Some(&p), None, &user(), true, &KEY).unwrap();
    let aces = &child.dacl.as_ref().unwrap().aces;
    assert_eq!(aces, &vec![
        Ace::allow(CONTAINER_INHERIT_ACE | INHERITED_ACE, KEY_READ, sid::users()),
        Ace::allow(INHERIT_ONLY_ACE | OBJECT_INHERIT_ACE | INHERITED_ACE, KEY_READ, sid::interactive()),
        Ace::allow(INHERITED_ACE, KEY_WRITE, sid::everyone()),
    ]);
    assert_eq!(child.control, SE_DACL_PRESENT | SE_DACL_AUTO_INHERITED);
    assert_eq!(child.owner, Some(sid::unix_id(1000)));
    assert_eq!(child.group, Some(sid::unix_id(100)));
    let grandchild = assign(Some(&child), None, &user(), true, &KEY).unwrap();
    assert_eq!(grandchild.dacl.unwrap().aces.len(), 2, "NP ACE stops after one generation");
}

#[test]
fn creator_owner_and_generic_rights_split_into_effective_and_inherit_only() {
    let p = parent(vec![Ace::allow(CONTAINER_INHERIT_ACE | INHERIT_ONLY_ACE, GENERIC_ALL, sid::creator_owner())]);
    let child = assign(Some(&p), None, &user(), true, &KEY).unwrap();
    assert_eq!(child.dacl.unwrap().aces, vec![
        Ace::allow(INHERITED_ACE, KEY_ALL_ACCESS, sid::unix_id(1000)),
        Ace::allow(CONTAINER_INHERIT_ACE | INHERIT_ONLY_ACE | INHERITED_ACE, GENERIC_ALL, sid::creator_owner()),
    ]);
}

#[test]
fn explicit_dacl_wins_and_defaulted_one_yields_to_parent() {
    let p = parent(vec![Ace::allow(CONTAINER_INHERIT_ACE, KEY_READ, sid::users())]);
    let mut explicit = Descriptor { control: SE_DACL_PRESENT, owner: None, group: None, sacl: None, dacl: Some(Acl::new(vec![Ace::allow(0, GENERIC_READ, sid::everyone())])) };
    let child = assign(Some(&p), Some(&explicit), &user(), true, &KEY).unwrap();
    assert_eq!(child.dacl.unwrap().aces, vec![Ace::allow(0, KEY_READ, sid::everyone())]);
    explicit.control |= SE_DACL_DEFAULTED;
    let child = assign(Some(&p), Some(&explicit), &user(), true, &KEY).unwrap();
    assert_eq!(child.dacl.unwrap().aces[0].sid, sid::users());
}

#[test]
fn no_inheritable_ace_falls_back_to_the_subject_default_dacl() {
    let p = parent(vec![Ace::allow(0, KEY_ALL_ACCESS, sid::administrators())]);
    let child = assign(Some(&p), None, &user(), true, &KEY).unwrap();
    assert_eq!(child.control & SE_DACL_AUTO_INHERITED, 0);
    assert_eq!(child.dacl.unwrap().aces, vec![Ace::allow(0, KEY_ALL_ACCESS, sid::unix_id(1000)), Ace::allow(0, KEY_ALL_ACCESS, sid::local_system())]);
}

#[test]
fn explicit_owner_must_be_one_the_subject_may_assign() {
    let explicit = Descriptor { control: 0, owner: Some(sid::administrators()), group: None, sacl: None, dacl: None };
    assert_eq!(assign(None, Some(&explicit), &user(), true, &KEY), Err(AssignError::InvalidOwner));
    assert!(assign(None, Some(&explicit), &Subject::from_unix(0, 0, &[]), true, &KEY).is_ok());
}
