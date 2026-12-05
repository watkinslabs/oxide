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
    for held in [sid::unix_id(1000), sid::unix_id(39), sid::everyone(), sid::users(), sid::interactive(), sid::authenticated_users()] { assert!(user.holds(&held, false)); }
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
