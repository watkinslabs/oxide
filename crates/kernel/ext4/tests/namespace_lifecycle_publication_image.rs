//! Namespace entry publication is independent of journal handle teardown.
extern crate alloc;
mod common;

use std::sync::Arc;
use vfs::fs::FileSystem;

fn mounted() -> (Arc<ext4::rootfs::Ext4Mount>, Arc<vfs::SuperBlock>) {
    common::boot_hosted_pmm();
    let disk = common::crash::CrashDisk::new(include_bytes!("mini-j.img"), 512);
    let fs = ext4::rootfs::Ext4Mount::open(disk).unwrap();
    let mount: Arc<dyn FileSystem> = fs.clone();
    let sb = common::realize_sb(mount.clone(), mount.root(), 0xe471, "ext4".into());
    (fs, sb)
}

#[test]
fn failed_unlink_inode_preparation_preserves_name_count_and_recovery() {
    let (fs, _sb) = mounted();
    let node = fs.state().create_at(b"/source", 0o600).unwrap();
    let m = &fs.state().mount;
    let ino = node.ino() as u32;
    let before = m.read_inode(ino).unwrap();
    m.begin_batch();
    m.fail_inode_write_for_tests(ino, 0);
    assert!(m.unlink(2, b"source").is_err());
    assert_eq!(m.lookup_path(b"/source"), Ok(ino));
    assert_eq!(m.read_inode(ino).unwrap(), before);
}

#[test]
fn failed_link_target_preparation_does_not_publish_alias() {
    let (fs, _sb) = mounted();
    let node = fs.state().create_at(b"/source", 0o600).unwrap();
    let m = &fs.state().mount;
    let ino = node.ino() as u32;
    let before = m.read_inode(ino).unwrap();
    m.begin_batch();
    m.fail_inode_write_for_tests(ino, 0);
    assert!(fs.state().link_at(b"/source", b"/alias").is_err());
    assert!(m.lookup_path(b"/alias").is_err());
    assert_eq!(m.read_inode(ino).unwrap(), before);
}

#[test]
fn failed_rmdir_parent_preparation_preserves_name_and_both_counts() {
    let (fs, _sb) = mounted();
    fs.state().mkdir_at(b"/child", 0o700).unwrap();
    let m = &fs.state().mount;
    let ino = m.lookup_path(b"/child").unwrap();
    let parent = m.read_inode(2).unwrap();
    let child = m.read_inode(ino).unwrap();
    m.begin_batch();
    m.fail_inode_write_for_tests(2, 0);
    assert!(m.rmdir(2, b"child").is_err());
    assert_eq!(m.lookup_path(b"/child"), Ok(ino));
    assert_eq!(m.read_inode(2).unwrap(), parent);
    assert_eq!(m.read_inode(ino).unwrap(), child);
}

#[test]
fn removing_an_absent_name_is_enoent_at_the_inode_operation() {
    let (_fs, sb) = mounted();
    let root = sb.s_root_inode().unwrap();
    assert!(matches!(root.unlink_child("absent"), Err(vfs::VfsError::Enoent)));
    assert!(matches!(root.rmdir("absent"), Err(vfs::VfsError::Enoent)));
}
