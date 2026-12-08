use super::{capture_command, stat_mtime};

#[test]
fn the_mtime_is_read_from_a_debugfs_stat() {
    let stat = "Inode: 12   Type: regular    Mode:  0644\n ctime: 0x6b1738ed:00000000 -- Mon Dec  7 17:53:33 2026\n atime: 0x6aa0a180:00000000 -- Tue Sep  8 20:00:00 2026\n mtime: 0x6aa0a180:00000000 -- Tue Sep  8 20:00:00 2026\n";
    assert_eq!(stat_mtime(stat), Some(0x6aa0_a180));
    assert_eq!(stat_mtime("Inode: 12\n"), None);
}

#[test]
fn the_capture_boot_exports_its_share_under_the_unit_tag() {
    let p = std::path::Path::new("/x");
    let cmd = capture_command(p, p, "id", p);
    let tag = cmd.get_envs().find(|(k, _)| *k == "OXIDE_QEMU_9P_TAG").and_then(|(_, v)| v);
    assert_eq!(tag, Some(std::ffi::OsStr::new(super::units::SHARE_TAG)));
}
