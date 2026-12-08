//! Machine tree authority (`31x§2`): what the administrators grant changes.
use super::*;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

fn base(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("oxide-machine-tree-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}
fn gid() -> u32 {
    // SAFETY: getgid takes no arguments and cannot fail.
    unsafe { libc::getgid() }
}
fn mode(path: &Path) -> u32 { fs::symlink_metadata(path).unwrap().mode() & 0o7777 }

/// Every directory becomes administrator-writable, setgid and sticky; shipped
/// files and anything behind a link keep the installer's modes.
#[test]
fn directories_take_the_administrators_grant_files_and_links_do_not() {
    let base = base("grant");
    let root = base.join("windows");
    for dir in ["system32/drivers/etc", "inf"] { fs::create_dir_all(root.join(dir)).unwrap(); }
    let outside = base.join("outside");
    fs::create_dir_all(&outside).unwrap();
    for dir in [&root, &root.join("system32"), &root.join("system32/drivers"), &root.join("system32/drivers/etc"), &root.join("inf"), &outside] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(root.join("system32/kernel32.dll"), b"MZ").unwrap();
    fs::set_permissions(root.join("system32/kernel32.dll"), fs::Permissions::from_mode(0o644)).unwrap();
    symlink(&outside, root.join("system32/linked")).unwrap();
    assert_eq!(grant(&root, gid()).unwrap(), Granted { dirs: 5 });
    for dir in ["", "system32", "system32/drivers", "system32/drivers/etc", "inf"] {
        assert_eq!(mode(&root.join(dir)), 0o3775, "{dir}");
        assert_eq!(fs::symlink_metadata(root.join(dir)).unwrap().gid(), gid());
    }
    assert_eq!(mode(&root.join("system32/kernel32.dll")), 0o644, "a shipped file keeps the installer's descriptor");
    assert_eq!(mode(&outside), 0o755, "a link is never followed");
    assert_eq!(grant(&root, gid()).unwrap(), Granted { dirs: 5 }, "idempotent");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn granted_mode_adds_group_write_setgid_and_sticky() {
    assert_eq!(granted_dir_mode(0o40755), 0o3775);
    assert_eq!(granted_dir_mode(0o700), 0o3720);
}

#[test]
fn a_missing_tree_grants_nothing_and_a_file_root_is_refused() {
    let base = base("edges");
    assert_eq!(grant(&base.join("absent"), gid()).unwrap(), Granted::default());
    fs::write(base.join("file"), b"").unwrap();
    assert!(grant(&base.join("file"), gid()).is_err());
    let _ = fs::remove_dir_all(&base);
}
