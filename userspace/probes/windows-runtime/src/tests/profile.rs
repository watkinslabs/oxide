use super::*;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

fn users(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("oxide-profile-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn me() -> (u32, u32) { (unsafe { libc::getuid() }, unsafe { libc::getgid() }) }

#[test]
fn profile_is_created_private_to_its_account_and_is_idempotent() {
    let root = users("create");
    let (uid, gid) = me();
    assert_eq!(ensure_profile(&root, uid, "alice", uid, gid).unwrap(), ProfileOutcome::Created);
    let metadata = fs::symlink_metadata(root.join("alice")).unwrap();
    assert!(metadata.is_dir());
    assert_eq!((metadata.uid(), metadata.gid(), metadata.mode() & 0o7777), (uid, gid, PROFILE_MODE));
    assert_eq!(ensure_profile(&root, uid, "alice", uid, gid).unwrap(), ProfileOutcome::Existing);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn existing_entries_are_never_taken_over() {
    let root = users("takeover");
    let (uid, gid) = me();
    fs::create_dir(root.join("bob")).unwrap();
    // A directory owned by someone else is refused, never re-owned.
    assert!(matches!(ensure_profile(&root, uid, "bob", uid + 1, gid), Err(ProfileError::Owner { .. })));
    symlink("/", root.join("eve")).unwrap();
    assert!(matches!(ensure_profile(&root, uid, "eve", uid, gid), Err(ProfileError::Symlink)));
    fs::write(root.join("file"), b"").unwrap();
    assert!(matches!(ensure_profile(&root, uid, "file", uid, gid), Err(ProfileError::NotDirectory)));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn users_root_must_be_system_owned_and_unwritable_by_others() {
    let root = users("insecure");
    let (uid, gid) = me();
    assert!(matches!(ensure_profile(&root, uid + 1, "alice", uid, gid), Err(ProfileError::UsersRootInsecure { .. })));
    fs::set_permissions(&root, fs::Permissions::from_mode(0o1777)).unwrap();
    assert!(matches!(ensure_profile(&root, uid, "alice", uid, gid), Err(ProfileError::UsersRootInsecure { .. })));
    assert!(!root.join("alice").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn names_must_be_one_windows_file_name_and_no_system_entry() {
    for name in ["alice", "a.b", "user-1_x", "com10", "lpt0"] { assert!(validate_name(name).is_ok(), "{name}"); }
    for name in ["", ".", "..", "a/b", "a\\b", "a:b", "a*", "trail.", "trail ", "CON", "nul.txt", "Com1", "lpt9", "a\u{1}b"] {
        assert!(matches!(validate_name(name), Err(ProfileError::InvalidName)), "{name:?}");
    }
    for name in ["public", "Default", "DEFAULT USER", "all users"] { assert!(matches!(validate_name(name), Err(ProfileError::SystemName)), "{name}"); }
}
