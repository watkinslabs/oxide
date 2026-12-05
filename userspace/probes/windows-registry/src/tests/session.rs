//! Database session ownership: the sidecar lock, contending sessions and
//! failed loads and commits.
use super::*;

#[test]
fn registry_session_lock_serializes_open_and_releases_on_drop() {
    use std::sync::{mpsc, Arc};
    let path = std::env::temp_dir().join(format!("oxide-registry-lock-{}", std::process::id()));
    let _ = fs::remove_file(&path); let _ = fs::remove_file(path.with_extension("oxide-registry.lock"));
    let first = RegistryStore::open(&path, crate::Hive::Account).unwrap();
    let lock_path = path.with_extension("oxide-registry.lock");
    let probe = OpenOptions::new().read(true).write(true).open(&lock_path).unwrap();
    // SAFETY: the probe descriptor is open for this test and remains valid for the call.
    let result = unsafe { libc::flock(probe.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(result, -1);
    assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EWOULDBLOCK));
    drop(probe);
    let (started_tx, started_rx) = mpsc::channel(); let (acquired_tx, acquired_rx) = mpsc::channel(); let shared = Arc::new(path.clone());
    let second_path = Arc::clone(&shared);
    let waiter = std::thread::spawn(move || { started_tx.send(()).unwrap(); let store = RegistryStore::open(&second_path, crate::Hive::Account).unwrap(); acquired_tx.send(()).unwrap(); drop(store); });
    started_rx.recv().unwrap(); assert!(acquired_rx.recv_timeout(std::time::Duration::from_millis(50)).is_err());
    drop(first); assert!(acquired_rx.recv_timeout(std::time::Duration::from_secs(1)).is_ok());
    waiter.join().unwrap(); let _ = fs::remove_file(path); let _ = fs::remove_file(shared.with_extension("oxide-registry.lock"));
}

#[test]
fn registry_session_lock_preserves_committed_writes_between_contending_sessions() {
    use std::sync::{mpsc, Arc};
    let path = std::env::temp_dir().join(format!("oxide-registry-contention-{}", std::process::id()));
    let lock_path = path.with_extension("oxide-registry.lock");
    let _ = fs::remove_file(&path); let _ = fs::remove_file(&lock_path);
    let mut first = RegistryStore::open(&path, crate::Hive::Account).unwrap();
    let first_key = first.registry_mut().create_handle(Root::CurrentUser, r"Software\First").unwrap();
    first.registry_mut().set_value_handle(first_key, "Committed", Value { kind: ValueType::Dword, data: vec![1, 0, 0, 0] }).unwrap();
    first.flush().unwrap();
    let (started_tx, started_rx) = mpsc::channel(); let (done_tx, done_rx) = mpsc::channel(); let shared = Arc::new(path.clone());
    let second_path = Arc::clone(&shared);
    let writer = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        let mut second = RegistryStore::open(&second_path, crate::Hive::Account).unwrap();
        let second_key = second.registry_mut().create_handle(Root::CurrentUser, r"Software\Second").unwrap();
        second.registry_mut().set_value_handle(second_key, "Committed", Value { kind: ValueType::Dword, data: vec![2, 0, 0, 0] }).unwrap();
        second.flush().unwrap(); done_tx.send(()).unwrap();
    });
    started_rx.recv().unwrap(); assert!(done_rx.recv_timeout(std::time::Duration::from_millis(50)).is_err());
    drop(first); done_rx.recv_timeout(std::time::Duration::from_secs(1)).unwrap(); writer.join().unwrap();
    let restored = RegistryStore::open(&path, crate::Hive::Account).unwrap();
    let first_key = restored.registry().open_key(Root::CurrentUser, r"software\first").unwrap();
    let second_key = restored.registry().open_key(Root::CurrentUser, r"software\second").unwrap();
    assert_eq!(restored.registry().query_value(&first_key, "committed").unwrap().data, vec![1, 0, 0, 0]);
    assert_eq!(restored.registry().query_value(&second_key, "committed").unwrap().data, vec![2, 0, 0, 0]);
    drop(restored); let _ = fs::remove_file(path); let _ = fs::remove_file(lock_path);
}

#[test]
fn failed_registry_load_releases_the_session_lock() {
    let path = std::env::temp_dir().join(format!("oxide-registry-load-failure-{}", std::process::id()));
    let lock_path = path.with_extension("oxide-registry.lock");
    let _ = fs::remove_file(&path); let _ = fs::remove_file(&lock_path);
    fs::write(&path, b"not-a-registry").unwrap();
    assert!(matches!(RegistryStore::open(&path, crate::Hive::Account), Err(Error::InvalidFile)));
    fs::remove_file(&path).unwrap();
    let store = RegistryStore::open(&path, crate::Hive::Account).unwrap();
    drop(store); let _ = fs::remove_file(path); let _ = fs::remove_file(lock_path);
}

#[test]
fn failed_commit_keeps_dirty_state_and_can_be_retried() {
    let path = std::env::temp_dir().join(format!("oxide-registry-commit-failure-{}", std::process::id()));
    let lock_path = path.with_extension("oxide-registry.lock");
    let _ = fs::remove_file(&path); let _ = fs::remove_dir(&path); let _ = fs::remove_file(&lock_path);
    let mut store = RegistryStore::open(&path, crate::Hive::Account).unwrap();
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    let key = store.registry_mut().create_handle(Root::CurrentUser, "Software\\Failure").unwrap();
    store.registry_mut().set_value_handle(key, "State", Value { kind: ValueType::Dword, data: vec![7, 0, 0, 0] }).unwrap();
    assert!(store.flush().is_err());
    assert!(store.is_dirty(), "a failed atomic replacement must not report a commit");
    fs::remove_dir(&path).unwrap(); store.flush().unwrap(); assert!(!store.is_dirty());
    drop(store);
    let restored = RegistryStore::open(&path, crate::Hive::Account).unwrap();
    let restored_key = restored.registry().open_key(Root::CurrentUser, "software\\failure").unwrap();
    assert_eq!(restored.registry().query_value(&restored_key, "state").unwrap().data, vec![7, 0, 0, 0]);
    drop(restored); let _ = fs::remove_file(path); let _ = fs::remove_file(lock_path);
}
