use super::*;
use std::os::unix::fs::symlink;

/// A DOS root whose `z` links a stand-in Unix root and whose `c` is a real
/// directory inside that root, as the image stages them.
fn fixture(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let base = std::env::temp_dir().join(format!("oxide-nt-names-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let unix = base.join("root");
    fs::create_dir_all(unix.join("usr/share/oxide/windows/nls")).unwrap();
    fs::create_dir_all(unix.join("windows/c/users/alice")).unwrap();
    let dos = unix.join("windows");
    symlink(&unix, dos.join("z")).unwrap();
    (base, dos)
}

#[test]
fn directory_maps_through_the_drive_whose_root_contains_it() {
    let (base, dos) = fixture("drive");
    let unix = base.join("root");
    let data = unix.join("usr/share/oxide/windows");
    assert_eq!(unix_to_nt_name(&dos, &data).unwrap(), r"\??\Z:\usr\share\oxide\windows");
    assert_eq!(unix_to_nt_name(&dos, &unix).unwrap(), r"\??\Z:\");
    // The deepest containing drive root wins: C: is nearer than Z:.
    assert_eq!(unix_to_nt_name(&dos, &unix.join("windows/c/users/alice")).unwrap(), r"\??\C:\users\alice");
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn unreachable_missing_or_relative_directories_have_no_nt_name() {
    let (base, dos) = fixture("none");
    let outside = base.join("outside");
    fs::create_dir_all(&outside).unwrap();
    assert_eq!(unix_to_nt_name(&dos, &outside), None);
    assert_eq!(unix_to_nt_name(&dos, &base.join("root/usr/missing")), None);
    assert_eq!(unix_to_nt_name(&dos, Path::new("usr/share")), None);
    fs::remove_dir_all(base).unwrap();
}
