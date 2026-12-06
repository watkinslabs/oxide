use crate::{sid, subject::*, Subject};

#[test]
fn root_is_administrator_and_service_account() {
    let root = Subject::from_unix(0, 0, &[]);
    assert!(root.holds(&sid::administrators(), false) && root.holds(&sid::local_system(), false));
    assert!(!root.holds(&sid::users(), false));
    assert!(root.has_privilege(SE_TAKE_OWNERSHIP_PRIVILEGE));
    assert_eq!(root.owner, sid::administrators());
    assert!(root.has_privilege(SE_BACKUP_PRIVILEGE) && root.has_privilege(SE_RESTORE_PRIVILEGE));
}

#[test]
fn account_is_a_standard_interactive_user() {
    let user = Subject::from_unix(1000, 1000, &[39, 1000]);
    for held in [sid::unix_id(1000), sid::unix_id(39), sid::everyone(), sid::local(), sid::users(), sid::interactive(), sid::authenticated_users()] { assert!(user.holds(&held, false)); }
    assert!(!user.holds(&sid::administrators(), false));
    assert_eq!(user.groups.iter().filter(|group| group.sid == sid::unix_id(1000)).count(), 1);
    assert_eq!(user.owner, sid::unix_id(1000));
    assert!(user.has_privilege(SE_CHANGE_NOTIFY_PRIVILEGE) && !user.has_privilege(SE_RESTORE_PRIVILEGE));
}

/// A member of the administrators group is an administrator account: it
/// holds Administrators and the override privileges, not LocalSystem, and
/// its new objects are owned by Administrators.
#[test]
fn administrators_group_member_is_an_administrator_account() {
    let admin = Subject::from_unix(1000, 1000, &[ADMINISTRATORS_GID]);
    assert!(admin.holds(&sid::administrators(), false) && admin.holds(&sid::users(), false));
    assert!(!admin.holds(&sid::local_system(), false));
    assert_eq!(admin.owner, sid::administrators());
    assert!(admin.may_own(&sid::administrators()));
    // The administrator set: twenty-one privileges, the override ones held
    // but disabled until adjusted, four enabled.
    assert_eq!(admin.privileges.len(), 21);
    assert!(!admin.has_privilege(SE_RESTORE_PRIVILEGE) && !admin.has_privilege(SE_DEBUG_PRIVILEGE));
    for luid in [SE_CHANGE_NOTIFY_PRIVILEGE, SE_LOAD_DRIVER_PRIVILEGE, SE_IMPERSONATE_PRIVILEGE, SE_CREATE_GLOBAL_PRIVILEGE] { assert!(admin.has_privilege(luid)); }
    assert!(admin.privileges.iter().any(|(luid, _)| *luid == SE_DEBUG_PRIVILEGE), "held, enableable");
    assert!(Subject::from_unix(1000, ADMINISTRATORS_GID, &[]).holds(&sid::administrators(), false));
}

#[test]
fn a_subject_round_trips_its_byte_form_and_refuses_trailing_bytes() {
    let mut subject = Subject::from_unix(1000, 1000, &[10, 44]);
    subject.privileges[0].1 = 0;
    let bytes = subject.encode().unwrap();
    assert_eq!(Subject::decode(&bytes), Some(subject.clone()));
    let mut trailing = bytes.clone(); trailing.push(0);
    assert_eq!(Subject::decode(&trailing), None);
    assert_eq!(Subject::decode(&bytes[..bytes.len() - 1]), None);
}

#[test]
fn a_connection_asserts_its_own_reduced_token_and_a_trusted_one_any() {
    let peer = Subject::from_unix(1000, 1000, &[44]);
    let mut reduced = Subject::from_unix(1000, 1000, &[]);
    reduced.privileges.clear();
    assert!(peer.may_assert(&reduced), "the same user with fewer groups and privileges");
    let mut extra = reduced.clone();
    extra.groups.push(crate::Group { sid: crate::sid::administrators(), attributes: 0 });
    assert!(!peer.may_assert(&extra), "a group the connection does not hold");
    let mut privileged = reduced.clone();
    privileged.privileges.push((super::super::subject::SE_RESTORE_PRIVILEGE, 0));
    assert!(!peer.may_assert(&privileged), "a privilege the connection does not hold");
    assert!(!peer.may_assert(&Subject::from_unix(2000, 2000, &[])), "another user");
    let system = Subject::from_unix(0, 0, &[]);
    assert!(system.may_assert(&Subject::from_unix(2000, 2000, &[])), "the trusted computing base asserts any token");
}

#[test]
fn a_sid_prints_as_its_text_form() {
    use alloc::string::ToString;
    assert_eq!(sid::local_system().to_string(), "S-1-5-18");
    assert_eq!(sid::administrators().to_string(), "S-1-5-32-544");
    assert_eq!(sid::unix_id(1000).to_string(), "S-1-5-21-0-0-0-1000");
}

/// A Unix id is a relative id of the local non-unique domain: five
/// sub-authorities, the last the id, as the object server's user SID.
#[test]
fn a_unix_id_is_a_domain_relative_id() {
    let user = sid::unix_id(1000);
    assert_eq!((user.authority(), user.subs()), (sid::NT_AUTHORITY, &[21, 0, 0, 0, 1000][..]));
    assert_eq!(user.to_vec().len(), 28);
    assert_eq!(sid::upgrade_legacy_unix_id(&sid::Sid::new(sid::NT_AUTHORITY, &[21, 1000])), Some(user.clone()));
    assert_eq!(sid::upgrade_legacy_unix_id(&user), None);
    assert_eq!(sid::upgrade_legacy_unix_id(&sid::administrators()), None);
    assert_eq!(sid::upgrade_legacy_unix_text("S-1-5-21-1000"), Some(user));
    for other in ["S-1-5-21-0-0-0-1000", "S-1-5-21-", "S-1-5-21-x", "S-1-5-32-544", "S-1-5-21-99999999999"] { assert_eq!(sid::upgrade_legacy_unix_text(other), None, "{other}"); }
}

#[test]
fn legacy_unix_sids_are_rewritten_in_a_descriptor() {
    use crate::{Ace, Acl, Descriptor};
    let legacy = sid::Sid::new(sid::NT_AUTHORITY, &[21, 1000]);
    let mut sd = Descriptor { control: 0, owner: Some(legacy.clone()), group: Some(sid::local_system()), sacl: None,
        dacl: Some(Acl::new(alloc::vec![Ace::allow(0, 1, legacy), Ace::allow(0, 1, sid::users())])) };
    assert!(sd.map_sids(sid::upgrade_legacy_unix_id));
    assert_eq!(sd.owner, Some(sid::unix_id(1000)));
    assert_eq!(sd.dacl.as_ref().unwrap().aces.iter().map(|ace| ace.sid.clone()).collect::<alloc::vec::Vec<_>>(), [sid::unix_id(1000), sid::users()]);
    assert!(!sd.map_sids(sid::upgrade_legacy_unix_id));
}

/// Every token holds the Local group (`S-1-2-0`) enabled, as an
/// interactive logon's token does, so a DACL granting Local applies.
#[test]
fn every_token_holds_the_local_group() {
    assert_eq!(alloc::string::ToString::to_string(&sid::local()), "S-1-2-0");
    for subject in [Subject::from_unix(0, 0, &[]), Subject::from_unix(1000, 1000, &[]), Subject::from_unix(1000, 1000, &[ADMINISTRATORS_GID])] {
        assert!(subject.holds(&sid::local(), false));
    }
}
