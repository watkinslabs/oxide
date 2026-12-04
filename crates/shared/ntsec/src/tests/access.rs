use alloc::vec;
use crate::{access::*, acl::*, descriptor::*, sid, subject::*, Subject};

fn sd(aces: vec::Vec<Ace>) -> Descriptor {
    Descriptor { control: SE_DACL_PRESENT, owner: Some(sid::administrators()), group: Some(sid::local_system()), sacl: None, dacl: Some(Acl::new(aces)) }
}
fn user() -> Subject { Subject::from_unix(1000, 1000, &[]) }
fn root() -> Subject { Subject::from_unix(0, 0, &[]) }

#[test]
fn null_dacl_grants_and_empty_dacl_denies() {
    let mut open = sd(vec![]); open.dacl = None;
    assert_eq!(access_check(&open, &user(), KEY_SET_VALUE, &KEY), Ok(KEY_SET_VALUE));
    assert_eq!(access_check(&open, &user(), MAXIMUM_ALLOWED, &KEY), Ok(KEY_ALL_ACCESS));
    assert_eq!(access_check(&sd(vec![]), &user(), KEY_QUERY_VALUE, &KEY), Err(Denied::AccessDenied));
}

#[test]
fn users_read_grants_key_read_and_refuses_write() {
    let key = sd(vec![Ace::allow(CONTAINER_INHERIT_ACE, KEY_READ, sid::users()), Ace::allow(0, KEY_ALL_ACCESS, sid::administrators())]);
    assert_eq!(access_check(&key, &user(), GENERIC_READ, &KEY), Ok(KEY_READ));
    assert_eq!(access_check(&key, &user(), KEY_READ | KEY_SET_VALUE, &KEY), Err(Denied::AccessDenied));
    assert_eq!(access_check(&key, &user(), MAXIMUM_ALLOWED, &KEY), Ok(KEY_READ));
    assert_eq!(access_check(&key, &root(), KEY_WRITE, &KEY), Ok(KEY_WRITE));
}

#[test]
fn ace_order_decides_between_deny_and_allow() {
    let deny_first = sd(vec![Ace::deny(0, KEY_SET_VALUE, sid::everyone()), Ace::allow(0, KEY_ALL_ACCESS, sid::users())]);
    assert_eq!(access_check(&deny_first, &user(), KEY_SET_VALUE, &KEY), Err(Denied::AccessDenied));
    assert_eq!(access_check(&deny_first, &user(), MAXIMUM_ALLOWED, &KEY), Ok(KEY_ALL_ACCESS & !KEY_SET_VALUE));
    let allow_first = sd(vec![Ace::allow(0, KEY_ALL_ACCESS, sid::users()), Ace::deny(0, KEY_SET_VALUE, sid::everyone())]);
    assert_eq!(access_check(&allow_first, &user(), KEY_SET_VALUE, &KEY), Ok(KEY_SET_VALUE));
    // A deny after the allow removes nothing already granted, even when every right is asked for.
    assert_eq!(access_check(&allow_first, &user(), MAXIMUM_ALLOWED, &KEY), Ok(KEY_ALL_ACCESS));
}

#[test]
fn inherit_only_aces_do_not_apply_to_the_object() {
    let key = sd(vec![Ace::allow(INHERIT_ONLY_ACE | CONTAINER_INHERIT_ACE, KEY_ALL_ACCESS, sid::users())]);
    assert_eq!(access_check(&key, &user(), KEY_QUERY_VALUE, &KEY), Err(Denied::AccessDenied));
}

#[test]
fn generic_ace_rights_are_mapped_before_matching() {
    let key = sd(vec![Ace::allow(0, GENERIC_WRITE, sid::users())]);
    assert_eq!(access_check(&key, &user(), KEY_CREATE_SUB_KEY, &KEY), Ok(KEY_CREATE_SUB_KEY));
}

#[test]
fn owner_holds_read_control_and_write_dac_only() {
    let mut key = sd(vec![]);
    key.owner = Some(sid::unix_id(1000));
    assert_eq!(access_check(&key, &user(), READ_CONTROL | WRITE_DAC, &KEY), Ok(READ_CONTROL | WRITE_DAC));
    assert_eq!(access_check(&key, &user(), DELETE, &KEY), Err(Denied::AccessDenied));
}

#[test]
fn deny_only_group_matches_deny_but_not_allow() {
    let mut subject = user();
    for group in &mut subject.groups { if group.sid == sid::users() { group.attributes |= SE_GROUP_USE_FOR_DENY_ONLY; } }
    let key = sd(vec![Ace::allow(0, KEY_READ, sid::users())]);
    assert_eq!(access_check(&key, &subject, KEY_READ, &KEY), Err(Denied::AccessDenied));
    let deny = sd(vec![Ace::deny(0, KEY_READ, sid::users()), Ace::allow(0, KEY_READ, sid::everyone())]);
    assert_eq!(access_check(&deny, &subject, KEY_QUERY_VALUE, &KEY), Err(Denied::AccessDenied));
}

#[test]
fn system_security_needs_privilege_and_take_ownership_grants_write_owner() {
    let key = sd(vec![Ace::allow(0, KEY_READ, sid::everyone())]);
    assert_eq!(access_check(&key, &user(), ACCESS_SYSTEM_SECURITY, &KEY), Err(Denied::PrivilegeNotHeld));
    assert_eq!(access_check(&key, &root(), ACCESS_SYSTEM_SECURITY, &KEY), Ok(ACCESS_SYSTEM_SECURITY));
    assert_eq!(access_check(&key, &root(), WRITE_OWNER, &KEY), Ok(WRITE_OWNER));
    assert_eq!(access_check(&key, &user(), WRITE_OWNER, &KEY), Err(Denied::AccessDenied));
}

#[test]
fn descriptor_without_owner_is_invalid() {
    let mut key = sd(vec![]); key.owner = None;
    assert_eq!(access_check(&key, &root(), KEY_READ, &KEY), Err(Denied::InvalidDescriptor));
}

/// `NtQuerySecurityObject` / `NtSetSecurityObject` handle rights per part.
#[test]
fn security_information_parts_name_their_handle_rights() {
    use crate::descriptor::*;
    assert_eq!(query_rights(OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION), READ_CONTROL);
    assert_eq!(query_rights(SACL_SECURITY_INFORMATION), ACCESS_SYSTEM_SECURITY);
    assert_eq!(set_rights(OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION), WRITE_OWNER);
    assert_eq!(set_rights(DACL_SECURITY_INFORMATION), WRITE_DAC);
    assert_eq!(set_rights(DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION), WRITE_DAC | ACCESS_SYSTEM_SECURITY);
}
