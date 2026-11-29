//! An indexed directory must find its entries using the filesystem's Unicode and hash settings.
extern crate alloc;
mod common;

use std::{fs, process::Command};
use common::crash::CrashDisk;
use ext4::rootfs::Ext4Mount;

#[test]
fn aliases_reach_the_same_leaf_after_directory_splits() {
    let path = std::env::temp_dir().join(format!("oxide-casefold-{}.img", std::process::id()));
    let img = fs::File::create_new(&path).unwrap();
    img.set_len(8 << 20).unwrap();
    let mkfs = Command::new("mke2fs").args(["-q", "-F", "-t", "ext4", "-b", "1024",
        "-O", "casefold,dir_index,^has_journal,^resize_inode"]).arg(&path).status().unwrap();
    assert!(mkfs.success());
    for op in ["mkdir /index", "set_inode_field /index flags 0x40080000", "set_super_value flags 2"] {
        assert!(Command::new("debugfs").args(["-w", "-R", op]).arg(&path).status().unwrap().success());
    }
    let disk = CrashDisk::new(&fs::read(&path).unwrap(), 512);
    let fsys = Ext4Mount::open(disk.clone()).unwrap();
    let _sb = common::realize_sb(fsys.clone(), None, 0, "fold".into());
    let m = &fsys.state().mount;
    let dir = m.lookup_path(b"/index").unwrap();
    let mut inodes = Vec::new();
    for i in 0..240 {
        let name = format!("Ångström-{i:04}");
        inodes.push(m.create_file(dir, name.as_bytes(), 0o600, 0, 0).unwrap());
    }
    let dir = m.read_inode(dir).unwrap();
    assert_ne!(dir.i_flags & ext4::EXT4_INDEX_FL, 0);
    for (i, ino) in inodes.into_iter().enumerate() {
        let alias = format!("a\u{30a}NGSTRÖM-{i:04}");
        assert_eq!(m.lookup_in_dir(&dir, alias.as_bytes()), Ok(ino), "{alias}");
    }
    m.commit_batch().unwrap();
    m.mark_state_clean().unwrap();
    fs::write(&path, disk.snapshot()).unwrap();
    let check = Command::new("e2fsck").arg("-fn").arg(&path).output().unwrap();
    fs::remove_file(path).unwrap();
    assert!(check.status.success(), "{}", String::from_utf8_lossy(&check.stdout));
}
