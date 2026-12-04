use crate::{sid, subject::*, Subject};

#[test]
fn root_is_administrator_and_service_account() {
    let root = Subject::from_unix(0, 0, &[]);
    assert!(root.holds(&sid::administrators(), false) && root.holds(&sid::local_system(), false));
    assert!(!root.holds(&sid::users(), false));
    assert_eq!(root.owner, sid::administrators());
    assert!(root.has_privilege(SE_BACKUP_PRIVILEGE) && root.has_privilege(SE_RESTORE_PRIVILEGE));
}

#[test]
fn account_is_a_standard_interactive_user() {
    let user = Subject::from_unix(1000, 1000, &[10, 1000]);
    for held in [sid::unix_id(1000), sid::unix_id(10), sid::everyone(), sid::users(), sid::interactive(), sid::authenticated_users()] { assert!(user.holds(&held, false)); }
    assert!(!user.holds(&sid::administrators(), false));
    assert_eq!(user.groups.iter().filter(|group| group.sid == sid::unix_id(1000)).count(), 1);
    assert_eq!(user.owner, sid::unix_id(1000));
    assert!(user.has_privilege(SE_CHANGE_NOTIFY_PRIVILEGE) && !user.has_privilege(SE_RESTORE_PRIVILEGE));
}
