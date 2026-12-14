//! Key-change subscriptions: exact, subtree and filtered watches, one-shot
//! completion and explicit release.
use super::*;

#[test]
fn subtree_notification_wakes_for_descendant_value_mutation() {
    let path = std::env::temp_dir().join(format!("oxide-registry-subtree-{}.db", std::process::id()));
    let _ = fs::remove_file(&path);
    let mut store = RegistryStore::open(&path, crate::Hive::Account).unwrap();
    crate::tests::parents(&mut store, Root::CurrentUser, "Software\\Oxide");
    let parent = match store.execute(Request::Create { root: Root::CurrentUser, subkey: "Software\\Oxide".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }) { Response::Created { handle: key, .. } => key, other => panic!("unexpected response: {other:?}") };
    let child = match store.execute(Request::CreateRelative { key: parent, subkey: "Settings".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }) { Response::Created { handle: key, .. } => key, other => panic!("unexpected response: {other:?}") };
    let subscription = match store.execute(Request::Subscribe { key: parent, filter: REG_NOTIFY_CHANGE_LAST_SET, subtree: true }) { Response::Subscription(id) => id, other => panic!("unexpected response: {other:?}") };
    assert!(store.take_fired().is_empty());
    assert_eq!(store.execute(Request::Set { key: child, name: "Ready".into(), value: Value { kind: ValueType::Dword, data: vec![1, 0, 0, 0] } }), Response::Success);
    assert_eq!(store.take_fired(), vec![subscription]);
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(std::env::temp_dir().join(format!("oxide-registry-subtree-{}.oxide-registry.lock", std::process::id())));
}

#[test]
fn canonical_owner_queues_exact_or_subtree_last_set_notifications() {
    let path = std::env::temp_dir().join(format!("oxide-registry-notify-{}", std::process::id())); let _ = fs::remove_file(&path);
    let mut store = RegistryStore::open(&path, crate::Hive::Account).unwrap();
    crate::tests::parents(&mut store, Root::CurrentUser, "Software\\Notify");
    let key = match store.execute(Request::Create { root: Root::CurrentUser, subkey: "Software\\Notify".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }) { Response::Created { handle: key, .. } => key, response => panic!("unexpected response: {response:?}") };
    let child = match store.execute(Request::CreateRelative { key, subkey: "Child".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }) { Response::Created { handle: child, .. } => child, response => panic!("unexpected response: {response:?}") };
    let subscription = match store.execute(Request::Subscribe { key, filter: REG_NOTIFY_CHANGE_LAST_SET, subtree: false }) { Response::Subscription(id) => id, response => panic!("unexpected response: {response:?}") };
    assert!(store.take_fired().is_empty());
    assert_eq!(store.execute(Request::Set { key: child, name: "ignored".into(), value: Value { kind: ValueType::Dword, data: vec![1, 0, 0, 0] } }), Response::Success);
    assert!(store.take_fired().is_empty());
    assert_eq!(store.execute(Request::Set { key, name: "changed".into(), value: Value { kind: ValueType::Dword, data: vec![2, 0, 0, 0] } }), Response::Success);
    assert_eq!(store.take_fired(), vec![subscription]);
    assert!(matches!(store.execute(Request::Subscribe { key, filter: REG_NOTIFY_CHANGE_LAST_SET, subtree: true }), Response::Subscription(_)));
    fs::remove_file(path).ok();
}

#[test]
fn notifications_are_one_shot_and_multiple_watchers_share_a_key() {
    let path = std::env::temp_dir().join(format!("oxide-registry-notify-lifetime-{}", std::process::id())); let _ = fs::remove_file(&path);
    let mut store = RegistryStore::open(&path, crate::Hive::Account).unwrap();
    crate::tests::parents(&mut store, Root::CurrentUser, r"Software\Lifetime");
    let key = match store.execute(Request::Create { root: Root::CurrentUser, subkey: r"Software\Lifetime".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }) { Response::Created { handle: key, .. } => key, response => panic!("unexpected response: {response:?}") };
    let first = match store.execute(Request::Subscribe { key, filter: REG_NOTIFY_CHANGE_LAST_SET, subtree: false }) { Response::Subscription(id) => id, response => panic!("unexpected response: {response:?}") };
    let second = match store.execute(Request::Subscribe { key, filter: REG_NOTIFY_CHANGE_LAST_SET, subtree: false }) { Response::Subscription(id) => id, response => panic!("unexpected response: {response:?}") };
    assert_ne!(first, second);
    assert_eq!(store.execute(Request::Set { key, name: "Changed".into(), value: Value { kind: ValueType::Dword, data: vec![1, 0, 0, 0] } }), Response::Success);
    assert_eq!(store.take_fired(), vec![first, second]);
    assert_eq!(store.execute(Request::Set { key, name: "Again".into(), value: Value { kind: ValueType::Dword, data: vec![1, 0, 0, 0] } }), Response::Success);
    assert!(store.take_fired().is_empty(), "a fired subscription is gone");
    assert_eq!(store.execute(Request::Unsubscribe { subscription: first }), Response::Failure(Error::MissingKey));
    fs::remove_file(path).ok();
}

#[test]
fn zero_filter_matches_every_change_class() {
    let path = std::env::temp_dir().join(format!("oxide-registry-notify-zero-filter-{}", std::process::id())); let _ = fs::remove_file(&path);
    let mut store = RegistryStore::open(&path, crate::Hive::Account).unwrap();
    crate::tests::parents(&mut store, Root::CurrentUser, r"Software\ZeroFilter");
    let key = match store.execute(Request::Create { root: Root::CurrentUser, subkey: r"Software\ZeroFilter".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }) { Response::Created { handle: key, .. } => key, response => panic!("unexpected response: {response:?}") };
    let subscription = match store.execute(Request::Subscribe { key, filter: 0, subtree: false }) { Response::Subscription(id) => id, response => panic!("unexpected response: {response:?}") };
    assert_eq!(store.execute(Request::Set { key, name: "Changed".into(), value: Value { kind: ValueType::Dword, data: vec![1, 0, 0, 0] } }), Response::Success);
    assert_eq!(store.take_fired(), vec![subscription]);
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(std::env::temp_dir().join(format!("oxide-registry-notify-zero-filter-{}.oxide-registry.lock", std::process::id())));
}

#[test]
fn explicit_unsubscribe_releases_a_pending_notification() {
    let path = std::env::temp_dir().join(format!("oxide-registry-unsubscribe-{}", std::process::id())); let _ = fs::remove_file(&path);
    let mut store = RegistryStore::open(&path, crate::Hive::Account).unwrap();
    crate::tests::parents(&mut store, Root::CurrentUser, r"Software\Unsubscribe");
    let key = match store.execute(Request::Create { root: Root::CurrentUser, subkey: r"Software\Unsubscribe".into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }) { Response::Created { handle: key, .. } => key, response => panic!("unexpected response: {response:?}") };
    let subscription = match store.execute(Request::Subscribe { key, filter: REG_NOTIFY_CHANGE_LAST_SET, subtree: false }) { Response::Subscription(id) => id, response => panic!("unexpected response: {response:?}") };
    assert_eq!(store.execute(Request::Unsubscribe { subscription }), Response::Success);
    assert_eq!(store.execute(Request::Unsubscribe { subscription }), Response::Failure(Error::MissingKey));
    fs::remove_file(path).ok();
}

/// A change notifies every subscription whose filter holds it, through any
/// handle to the changed key, and a subtree subscription on a key above it;
/// creating or deleting a subkey is a name change of its parent.
#[test]
fn notifications_reach_every_matching_subscription_and_filter() {
    let mut store = RegistryStore::open(&std::env::temp_dir().join(format!("oxide-registry-notify-{}", std::process::id())), crate::Hive::Account).unwrap();
    let open = |store: &mut RegistryStore, subkey: &str| { crate::tests::parents(store, Root::CurrentUser, subkey); match store.execute(Request::Create { root: Root::CurrentUser, subkey: subkey.into(), options: 0, access: ntsec::access::MAXIMUM_ALLOWED, security: None, class: Name::new() }) { Response::Created { handle, .. } => handle, response => panic!("unexpected response: {response:?}") } };
    let watched = open(&mut store, r"Software\Watched");
    let writer = open(&mut store, r"Software\Watched");
    let subscribe = |store: &mut RegistryStore, key, filter, subtree| match store.execute(Request::Subscribe { key, filter, subtree }) { Response::Subscription(id) => id, response => panic!("unexpected response: {response:?}") };
    let names = subscribe(&mut store, watched, crate::REG_NOTIFY_CHANGE_NAME, false);
    let values = subscribe(&mut store, watched, crate::REG_NOTIFY_CHANGE_LAST_SET, false);
    let software = open(&mut store, "Software");
    let tree = subscribe(&mut store, software, crate::REG_NOTIFY_CHANGE_LAST_SET, true);
    let _ = store.take_fired();
    assert_eq!(store.execute(Request::Set { key: writer, name: "v".into(), value: Value { kind: ValueType::Dword, data: vec![1, 0, 0, 0] } }), Response::Success);
    let fired = store.take_fired();
    assert!(fired.contains(&values), "another handle's set reaches the watcher");
    assert!(fired.contains(&tree), "a subtree watcher above sees it");
    assert!(!fired.contains(&names), "a value set is no name change");
    let _ = open(&mut store, r"Software\Watched\Child");
    assert!(store.take_fired().contains(&names), "a new subkey is a name change");
}
