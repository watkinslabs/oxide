//! Default profile template: what is published, what is copied (`31x§2`).
use super::*;
use std::os::unix::fs::{symlink, MetadataExt};

fn base(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("oxide-default-profile-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(path.join("users")).unwrap();
    fs::set_permissions(path.join("users"), fs::Permissions::from_mode(0o755)).unwrap();
    path
}
fn me() -> (u32, u32) {
    // SAFETY: getuid/getgid take no arguments and cannot fail.
    unsafe { (libc::getuid(), libc::getgid()) }
}

/// The setup account's profile as the install leaves it.
fn setup_profile(base: &Path) -> PathBuf {
    let root = base.join("users/root");
    for dir in ["AppData/Roaming/Microsoft/Windows/Start Menu/Programs", "AppData/Local/Temp", "Documents", "Favorites"] { fs::create_dir_all(root.join(dir)).unwrap(); }
    fs::write(root.join("AppData/Local/Temp/run.tmp"), b"scratch").unwrap();
    fs::write(root.join("Favorites/default.url"), b"[InternetShortcut]").unwrap();
    fs::create_dir_all(base.join("home/Desktop")).unwrap();
    fs::write(base.join("home/Desktop/private.txt"), b"setup account file").unwrap();
    symlink(base.join("home/Desktop"), root.join("Desktop")).unwrap();
    root
}

#[test]
fn the_template_is_the_setup_profile_without_links_or_scratch() {
    let base = base("publish");
    let source = setup_profile(&base);
    let copied = publish(&source, &base.join("users")).unwrap();
    let template = template(&base.join("users"));
    assert_eq!(copied, Copied { dirs: 12, files: 1 });
    let desktop = fs::symlink_metadata(template.join("Desktop")).unwrap();
    assert!(desktop.is_dir(), "a linked shell folder becomes a plain folder");
    assert_eq!(fs::read_dir(template.join("Desktop")).unwrap().count(), 0, "nothing behind the setup account's link is copied");
    assert!(template.join("AppData/Local/Temp").is_dir());
    assert_eq!(fs::read_dir(template.join("AppData/Local/Temp")).unwrap().count(), 0, "scratch state stays out");
    assert_eq!(fs::read(template.join("Favorites/default.url")).unwrap(), b"[InternetShortcut]");
    assert!(template.join("AppData/Roaming/Microsoft/Windows/Start Menu/Programs").is_dir());
    for (path, mode) in [("", TEMPLATE_DIR_MODE), ("Documents", TEMPLATE_DIR_MODE), ("Favorites/default.url", TEMPLATE_FILE_MODE)] {
        assert_eq!(fs::metadata(template.join(path)).unwrap().mode() & 0o7777, mode, "{path}");
    }
    // Republishing replaces the template whole; no staging entry remains.
    fs::write(template.join("stale.txt"), b"old").unwrap();
    publish(&source, &base.join("users")).unwrap();
    assert!(!template.join("stale.txt").exists());
    let names: Vec<_> = fs::read_dir(base.join("users")).unwrap().map(|entry| entry.unwrap().file_name()).collect();
    assert_eq!(names.len(), 2, "{names:?}");
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_new_profile_receives_the_template_once_owned_by_its_account() {
    let base = base("copy");
    publish(&setup_profile(&base), &base.join("users")).unwrap();
    let (uid, gid) = me();
    let users = base.join("users");
    crate::profile::ensure_profile(&users, uid, "alice", uid, gid).unwrap();
    let first = copy_into(&template(&users), &users, "alice", uid, gid).unwrap();
    assert_eq!(first, Copied { dirs: 11, files: 1 });
    let profile = users.join("alice");
    for path in ["Desktop", "Documents", "AppData/Local/Temp", "Favorites/default.url"] {
        let metadata = fs::symlink_metadata(profile.join(path)).unwrap();
        assert_eq!((metadata.uid(), metadata.gid()), (uid, gid), "{path}");
    }
    assert_eq!(fs::metadata(&profile).unwrap().mode() & 0o7777, 0o700, "the profile top stays private");
    // Second logon: nothing copied, the account's own changes stand.
    fs::write(profile.join("Favorites/default.url"), b"edited").unwrap();
    fs::remove_dir(profile.join("Documents")).unwrap();
    let second = copy_into(&template(&users), &users, "alice", uid, gid).unwrap();
    assert_eq!(second, Copied { dirs: 1, files: 0 }, "only the missing folder returns");
    assert_eq!(fs::read(profile.join("Favorites/default.url")).unwrap(), b"edited");
    assert_eq!(copy_into(&template(&users), &users, "alice", uid, gid).unwrap(), Copied::default());
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn application_defaults_survive_setup_and_keep_account_edits_private() {
    let base = base("application");
    let users = base.join("users");
    let apps = base.join("application-profile");
    let source = setup_profile(&base);
    let (uid, gid) = me();
    let file = "AppData/Local/game/game.cfg";
    fs::create_dir_all(apps.join("AppData/Local/game")).unwrap();
    fs::write(apps.join(file), b"initial").unwrap();
    let login = |name| {
        crate::profile::ensure_profile(&users, uid, name, uid, gid).unwrap();
        copy_into(&template(&users), &users, name, uid, gid).unwrap();
        copy_into(&apps, &users, name, uid, gid).unwrap()
    };
    publish(&source, &users).unwrap();
    assert_eq!(login("alice").files, 1);
    fs::write(users.join("alice").join(file), b"edited").unwrap();
    publish(&source, &users).unwrap();
    assert_eq!(login("alice"), Copied::default());
    assert_eq!(login("bob").files, 1);
    assert_eq!(fs::read(users.join("alice").join(file)).unwrap(), b"edited");
    assert_eq!(fs::read(users.join("bob").join(file)).unwrap(), b"initial");
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn an_account_link_in_its_profile_is_never_followed() {
    let base = base("link");
    publish(&setup_profile(&base), &base.join("users")).unwrap();
    let (uid, gid) = me();
    let users = base.join("users");
    crate::profile::ensure_profile(&users, uid, "alice", uid, gid).unwrap();
    let outside = base.join("outside");
    fs::create_dir_all(&outside).unwrap();
    symlink(&outside, users.join("alice/Favorites")).unwrap();
    copy_into(&template(&users), &users, "alice", uid, gid).unwrap();
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0, "a privileged copy must not write through the account's link");
    assert!(matches!(copy_into(&template(&users), &users, "bob", uid, gid), Err(ProfileError::Io(_))), "no profile, no copy");
    fs::remove_dir_all(base).unwrap();
}

/// A previous template a union mount cannot move (`EXDEV`, a lower-layer
/// directory) is removed in place; any other rename failure stands.
#[test]
fn an_unmovable_previous_template_is_removed_in_place() {
    let dir = std::env::temp_dir().join(format!("oxide-default-retire-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (target, retired) = (dir.join("Default"), dir.join("Default.old"));
    std::fs::create_dir_all(target.join("Desktop")).unwrap();
    let exdev = |_: &Path, _: &Path| Err(io::Error::from(io::ErrorKind::CrossesDevices));
    retire(&target, &retired, exdev).unwrap();
    assert!(!target.exists() && !retired.exists());
    std::fs::create_dir_all(&target).unwrap();
    let denied = |_: &Path, _: &Path| Err(io::Error::from(io::ErrorKind::PermissionDenied));
    assert_eq!(retire(&target, &retired, denied).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert!(target.is_dir(), "only a move the mount refuses falls back to removal");
    std::fs::remove_dir_all(&dir).unwrap();
}
