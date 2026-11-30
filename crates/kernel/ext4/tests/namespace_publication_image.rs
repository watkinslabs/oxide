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
fn replacement_preparation_failure_preserves_source_and_victim() {
    let (fs, _sb) = mounted();
    let first = fs.state().create_at(b"/source", 0o600).unwrap();
    let second = fs.state().create_at(b"/victim", 0o600).unwrap();
    let m = &fs.state().mount;
    let before = (m.state_free_inodes(), m.state_free_blocks());
    m.begin_batch();
    m.fail_metadata_write_after_for_tests(0);
    assert_eq!(fs.state().rename_at(b"/source", b"/victim"), Err(vfs::VfsError::Eio));
    assert_eq!(m.lookup_path(b"/source"), Ok(first.ino() as u32));
    assert_eq!(m.lookup_path(b"/victim"), Ok(second.ino() as u32));
    assert_eq!((m.state_free_inodes(), m.state_free_blocks()), before);
}

#[test]
fn exchange_preparation_failure_after_first_edit_preserves_both_names() {
    let (fs, _sb) = mounted();
    let first = fs.state().create_at(b"/first", 0o600).unwrap();
    let second = fs.state().create_at(b"/second", 0o600).unwrap();
    let m = &fs.state().mount;
    m.begin_batch();
    m.fail_metadata_write_after_for_tests(1);
    assert_eq!(fs.state().exchange_at(b"/first", b"/second"), Err(vfs::VfsError::Eio));
    assert_eq!(m.lookup_path(b"/first"), Ok(first.ino() as u32));
    assert_eq!(m.lookup_path(b"/second"), Ok(second.ino() as u32));
}

#[test]
fn same_leaf_exchange_composes_both_edits_and_preserves_neighbor() {
    let (fs, _sb) = mounted();
    let first = fs.state().create_at(b"/first", 0o600).unwrap();
    let second = fs.state().create_at(b"/second", 0o640).unwrap();
    let neighbor = fs.state().create_at(b"/neighbor", 0o644).unwrap();
    let m = &fs.state().mount;
    m.begin_batch();
    fs.state().exchange_at(b"/first", b"/second").unwrap();
    assert_eq!(m.lookup_path(b"/first"), Ok(second.ino() as u32));
    assert_eq!(m.lookup_path(b"/second"), Ok(first.ino() as u32));
    assert_eq!(m.lookup_path(b"/neighbor"), Ok(neighbor.ino() as u32));
    for ino in [first.ino(), second.ino(), neighbor.ino()] {
        assert_eq!(m.read_inode(ino as u32).unwrap().links_count, 1);
    }
    m.commit_batch().unwrap();
}

#[test]
fn replacement_preparation_after_first_edit_preserves_both_names() {
    let (fs, _sb) = mounted();
    let first = fs.state().create_at(b"/source", 0o600).unwrap();
    let second = fs.state().create_at(b"/victim", 0o600).unwrap();
    let m = &fs.state().mount;
    m.begin_batch();
    m.fail_metadata_write_after_for_tests(1);
    assert_eq!(fs.state().rename_at(b"/source", b"/victim"), Err(vfs::VfsError::Eio));
    assert_eq!(m.lookup_path(b"/victim"), Ok(second.ino() as u32));
    assert_eq!(m.lookup_path(b"/source"), Ok(first.ino() as u32));
}
