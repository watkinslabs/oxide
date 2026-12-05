use alloc::vec;
use super::{NtToken, NtTokenGroup, NtTokenPrivilege, TokenKind, BadImpersonationLevel, SECURITY_ANONYMOUS, SECURITY_DELEGATION,
    SECURITY_IDENTIFICATION, SECURITY_IMPERSONATION};

const ENABLED: u32 = 2;
const REMOVED: u32 = 4;

/// The user SID is the reference's five-sub-authority domain SID, its
/// relative id the uid; every group SID keeps its own length.
#[test]
fn the_user_sid_is_a_domain_relative_id_of_the_uid() {
    let token = NtToken::new(1000, 1001);
    assert_eq!(token.user_sid().to_vec().len(), 28);
    assert_eq!(token.user_sid().subs(), &[21, 0, 0, 0, 1000]);
    let domain_users = ntsec::sid::domain_users();
    token.replace_groups(vec![NtTokenGroup { sid: domain_users.clone(), attributes: 4 }]);
    assert!(token.has_sid(&domain_users));
    assert_eq!(token.groups()[0].sid.to_vec(), domain_users.to_vec());
}

#[test]
fn replacing_groups_preserves_credential_snapshot() {
    let token = NtToken::new(1000, 1001);
    let group = ntsec::sid::unix_id(2000);
    token.replace_groups(vec![NtTokenGroup { sid: group.clone(), attributes: 4 }]);
    assert_eq!(token.uid(), 1000);
    assert_eq!(token.gid(), 1001);
    assert!(token.has_sid(&group));
    assert!(!token.has_sid(&ntsec::sid::unix_id(1001)));
}

/// The token's groups and privileges are the shared identity's, so an
/// access check through `subject()` matches the registry service's.
#[test]
fn token_identity_is_the_shared_unix_identity() {
    let token = NtToken::with_groups(1000, 1001, &[39]);
    assert_eq!(token.subject(), ntsec::Subject::from_unix(1000, 1001, &[39]));
    assert!(!token.subject().holds(&ntsec::sid::administrators(), false));
    let root = NtToken::new(0, 0);
    assert!(root.subject().holds(&ntsec::sid::administrators(), false));
    assert!(root.subject().has_privilege(ntsec::subject::SE_RESTORE_PRIVILEGE));
    token.replace_groups(vec![]);
    assert!(!token.subject().holds(&ntsec::sid::users(), false), "adjusted groups reach the check");
}

/// A new token reports the identity's default DACL, owner and primary group
/// rather than none: SYSTEM and the user get every right.
#[test]
fn new_token_carries_the_identity_default_dacl_owner_and_group() {
    let token = NtToken::new(1000, 1001);
    let subject = ntsec::Subject::from_unix(1000, 1001, &[]);
    let acl = ntsec::Acl::decode(&token.default_dacl().expect("default DACL")).unwrap();
    assert_eq!(acl, subject.default_dacl);
    assert_eq!(token.owner_sid(), subject.owner.to_vec().as_slice());
    assert_eq!(token.primary_group_sid(), ntsec::sid::unix_id(1001).to_vec().as_slice());
    assert_eq!(token.kind(), TokenKind::Primary);
    assert_ne!(token.token_id(), NtToken::new(1000, 1001).token_id(), "every token has its own id");
}

/// A removal drops the privilege; the previous state lists only the changed
/// privileges, bounded by the caller's room; an unknown one is reported.
#[test]
fn adjust_privileges_reports_changed_entries_and_removes() {
    let token = NtToken::new(1000, 1001);
    token.add_privilege(NtTokenPrivilege { luid: 0x11, attributes: 0 });
    token.add_privilege(NtTokenPrivilege { luid: 0x12, attributes: 3 });
    let before = token.modified_id();
    let (previous, all) = token.adjust_privileges(&[NtTokenPrivilege { luid: 0x11, attributes: ENABLED }], 8);
    assert!(all);
    assert_eq!(previous, vec![NtTokenPrivilege { luid: 0x11, attributes: 0 }]);
    assert_ne!(token.modified_id(), before, "a change takes a new modified id");
    let (previous, all) = token.adjust_privileges(&[NtTokenPrivilege { luid: 0x12, attributes: REMOVED }, NtTokenPrivilege { luid: 0x99, attributes: ENABLED }], 8);
    assert!(!all, "an unheld privilege is not assigned");
    assert!(previous.is_empty());
    assert!(token.privileges().iter().all(|privilege| privilege.luid != 0x12), "removed privilege is gone");
    let (previous, _) = token.adjust_privileges(&[NtTokenPrivilege { luid: 0x11, attributes: 0 }, NtTokenPrivilege { luid: 23, attributes: 0 }], 1);
    assert_eq!(previous.len(), 1, "previous state is bounded by the caller's room");
    assert!(token.privileges().iter().all(|privilege| privilege.attributes & ENABLED == 0 || privilege.luid != 0x11));
}

#[test]
fn disabling_privileges_keeps_the_default_bit() {
    let token = NtToken::new(1000, 1001);
    token.add_privilege(NtTokenPrivilege { luid: 0x11, attributes: 3 });
    token.disable_privileges();
    assert!(token.privileges().iter().all(|held| held.attributes == 1));
}

/// A duplicate is a separate token: changing one leaves the other.
#[test]
fn duplicate_is_a_deep_copy() {
    let token = NtToken::new(1000, 1001);
    let copy = token.duplicate(true, 0, &[], &[]).unwrap();
    copy.replace_groups(vec![]);
    copy.disable_privileges();
    assert!(!token.groups().is_empty());
    assert!(token.privileges().iter().any(|privilege| privilege.attributes & ENABLED != 0));
    assert_eq!(copy.kind(), TokenKind::Primary);
    assert_ne!(copy.token_id(), token.token_id());
}

/// Type and level are the caller's; a level beyond delegation, or above an
/// impersonation source's own, is refused.
#[test]
fn duplicate_records_type_and_level() {
    let primary = NtToken::new(1000, 1001);
    let imp = primary.duplicate(false, SECURITY_IMPERSONATION, &[], &[]).unwrap();
    assert_eq!(imp.kind(), TokenKind::Impersonation(SECURITY_IMPERSONATION));
    assert_eq!(imp.kind().token_type(), 2);
    assert_eq!(primary.duplicate(false, SECURITY_DELEGATION + 1, &[], &[]).err(), Some(BadImpersonationLevel));
    assert_eq!(imp.duplicate(false, SECURITY_DELEGATION, &[], &[]).err(), Some(BadImpersonationLevel));
    assert!(imp.duplicate(false, SECURITY_IDENTIFICATION, &[], &[]).is_ok());
    assert!(imp.duplicate(true, 0, &[], &[]).is_ok(), "an impersonation token makes a primary one");
    assert!(primary.duplicate(false, SECURITY_ANONYMOUS, &[], &[]).unwrap().kind().is_anonymous());
    assert_eq!(primary.kind().level(), -1);
}

/// Filtering keeps a disabled group as deny-only and drops privileges.
#[test]
fn filtered_groups_are_deny_only_and_privileges_removed() {
    let token = NtToken::new(1000, 1001);
    let group = ntsec::sid::unix_id(2000);
    token.replace_groups(vec![NtTokenGroup { sid: group.clone(), attributes: 7 }]);
    token.add_privilege(NtTokenPrivilege { luid: 0x22, attributes: 3 });
    let filtered = token.duplicate(true, 0, &[0x22], &[group.clone()]).unwrap();
    let kept = filtered.groups();
    assert_eq!(kept.len(), 1, "a disabled group stays listed");
    assert_eq!(kept[0].attributes, 1 | 0x10);
    assert!(!filtered.has_sid(&group));
    assert!(filtered.privileges().iter().all(|privilege| privilege.luid != 0x22));
    assert!(token.has_sid(&group));
    assert!(token.privileges().iter().any(|privilege| privilege.luid == 0x22));
}

#[test]
fn adjust_groups_returns_replaced_state() {
    let token = NtToken::new(1000, 1001);
    let replacement = ntsec::sid::unix_id(2000);
    token.replace_groups(vec![NtTokenGroup { sid: replacement.clone(), attributes: 4 }]);
    let previous = token.adjust_groups(false, vec![NtTokenGroup { sid: ntsec::sid::unix_id(3000), attributes: 4 }]);
    assert_eq!(previous, vec![NtTokenGroup { sid: replacement, attributes: 4 }]);
    assert!(token.has_sid(&ntsec::sid::unix_id(3000)));
    let previous = token.adjust_groups(true, alloc::vec::Vec::new());
    assert_eq!(previous[0].sid, ntsec::sid::unix_id(3000));
    assert!(token.has_sid(&ntsec::sid::unix_id(1001)));
}

/// Administrators-holding default tokens report elevated.
#[test]
fn elevation_follows_administrators_membership() {
    assert!(NtToken::new(0, 0).is_elevated());
    assert!(!NtToken::new(1000, 1001).is_elevated());
}

/// LUIDs are unique and strictly increasing.
#[test]
fn luids_are_unique() {
    let first = super::allocate_luid().unwrap();
    let second = super::allocate_luid().unwrap();
    assert!(second > first && first > 1000);
}

fn task(tid: u32) -> crate::Task { crate::Task::new(tid, "token", crate::SchedClass::Normal { weight: 1024 }) }

/// One process token: every lookup is the same object, so an adjustment
/// through one handle is seen through the next open.
#[test]
fn process_token_is_one_object_per_process() {
    let task = task(0x7a01);
    let first = super::process_token(&task);
    let second = super::process_token(&task);
    assert!(alloc::sync::Arc::ptr_eq(&first, &second));
    first.disable_privileges();
    assert!(second.privileges().iter().all(|privilege| privilege.attributes & ENABLED == 0));
}

/// A thread acts with its impersonation token while it holds one; with
/// none it acts as its process and has no thread token.
#[test]
fn effective_token_prefers_the_impersonation_token() {
    let task = task(0x7a02);
    let process = super::process_token(&task);
    assert!(super::thread_token(&task).is_none());
    assert!(alloc::sync::Arc::ptr_eq(&super::effective_token(&task), &process));
    let imp = alloc::sync::Arc::new(process.duplicate(false, SECURITY_IMPERSONATION, &[], &[]).unwrap());
    super::set_thread_token(&task, Some(alloc::sync::Arc::clone(&imp)));
    assert!(alloc::sync::Arc::ptr_eq(&super::effective_token(&task), &imp));
    super::set_thread_token(&task, None);
    assert!(alloc::sync::Arc::ptr_eq(&super::effective_token(&task), &process));
}

/// A child process starts with a primary copy of its creator's token.
#[test]
fn child_inherits_a_primary_copy() {
    let parent = task(0x7a03);
    let child = task(0x7a04);
    let source = super::process_token(&parent);
    let imp = source.duplicate(false, SECURITY_IMPERSONATION, &[], &[]).unwrap();
    super::inherit_process_token(&child.thread_group, &imp);
    let token = super::process_token(&child);
    assert_eq!(token.kind(), TokenKind::Primary);
    assert!(!alloc::sync::Arc::ptr_eq(&token, &source));
}

/// A token's own descriptor carries the high mandatory label with owner,
/// group and DACL from the token; a duplicate keeps the label and takes its
/// own defaults; a process or thread object's descriptor lives with the
/// process or thread, so it outlives the object that answered one open.
#[test]
fn token_and_task_objects_carry_their_own_descriptors() {
    use ntsec::acl::SYSTEM_MANDATORY_LABEL_ACE_TYPE;
    let token = NtToken::new(1000, 1000);
    let sd = token.security().get().unwrap();
    let subject = token.subject();
    assert_eq!((sd.owner.as_ref(), sd.group.as_ref()), (Some(&subject.owner), Some(&subject.primary_group)));
    assert_eq!(sd.dacl.as_ref(), Some(&subject.default_dacl));
    let label = &sd.sacl.as_ref().unwrap().aces[0];
    assert_eq!((label.kind, label.sid.subs()), (SYSTEM_MANDATORY_LABEL_ACE_TYPE, &[0x3000u32][..]));
    let copy = token.duplicate(true, 0, &[], &[]).unwrap();
    assert_eq!(copy.security().get().unwrap().sacl, sd.sacl);
    let task = alloc::sync::Arc::new(task(0x7a05));
    let first = crate::nt_object::thread_object(&task);
    let incoming = ntsec::Descriptor { control: 0, owner: Some(ntsec::sid::administrators()), group: None, sacl: None, dacl: None };
    first.security().unwrap().store(&incoming, ntsec::descriptor::OWNER_SECURITY_INFORMATION, None);
    drop(first);
    let second = crate::nt_object::thread_object(&task);
    assert_eq!(second.security().unwrap().get().unwrap().owner, Some(ntsec::sid::administrators()));
}

/// An administrator account's token is the limited half of a linked pair,
/// not elevated; its linked token is the full, elevated identification
/// token. A standard user's token and the service account's are unsplit.
#[test]
fn administrator_tokens_are_limited_with_a_full_linked_token() {
    use super::{TOKEN_ELEVATION_TYPE_DEFAULT, TOKEN_ELEVATION_TYPE_FULL, TOKEN_ELEVATION_TYPE_LIMITED, SECURITY_IDENTIFICATION};
    let admin = NtToken::with_groups(1000, 1000, &[ntsec::subject::ADMINISTRATORS_GID]);
    assert_eq!(admin.elevation(), TOKEN_ELEVATION_TYPE_LIMITED);
    assert!(!admin.is_elevated());
    let linked = admin.linked().unwrap();
    assert_eq!((linked.elevation(), linked.kind()), (TOKEN_ELEVATION_TYPE_FULL, TokenKind::Impersonation(SECURITY_IDENTIFICATION)));
    assert!(linked.is_elevated());
    assert_eq!(linked.linked().unwrap().elevation(), TOKEN_ELEVATION_TYPE_LIMITED);
    for unsplit in [NtToken::new(1000, 1000), NtToken::new(0, 0)] {
        assert_eq!(unsplit.elevation(), TOKEN_ELEVATION_TYPE_DEFAULT);
        assert!(unsplit.linked().is_none());
    }
}
