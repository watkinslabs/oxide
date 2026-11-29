use super::journal_change_capable;
use core::sync::atomic::Ordering;
use namespace_identity::{allocate, initial, NamespaceKind};

#[test]
fn journal_mode_requires_sys_resource_in_the_initial_user_namespace() {
    let task = sched::Task::new(37, "journal-flags", sched::SchedClass::Normal { weight: 1024 });
    let caps = &task.security.creds.cap_effective;
    caps.store(0, Ordering::Release);
    assert!(!journal_change_capable(Some(&task)));
    caps.store(1 << sched::cap::SYS_RESOURCE, Ordering::Release);
    assert!(journal_change_capable(Some(&task)));
    let parent = initial(NamespaceKind::User);
    let child = allocate(NamespaceKind::User, parent.clone(), Some(parent)).unwrap();
    assert!(task.replace_namespace(child).is_ok());
    assert!(!journal_change_capable(Some(&task)));
}
