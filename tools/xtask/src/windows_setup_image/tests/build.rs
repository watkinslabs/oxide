use super::stat_mtime;

#[test]
fn the_mtime_is_read_from_a_debugfs_stat() {
    let stat = "Inode: 12   Type: regular    Mode:  0644\n ctime: 0x6b1738ed:00000000 -- Mon Dec  7 17:53:33 2026\n atime: 0x6aa0a180:00000000 -- Tue Sep  8 20:00:00 2026\n mtime: 0x6aa0a180:00000000 -- Tue Sep  8 20:00:00 2026\n";
    assert_eq!(stat_mtime(stat), Some(0x6aa0_a180));
    assert_eq!(stat_mtime("Inode: 12\n"), None);
}
