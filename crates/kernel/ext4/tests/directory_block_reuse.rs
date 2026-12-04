//! Reallocating a directory block must replace its previous journal image.
extern crate alloc;
mod common;
use common::crash::{CrashDisk, CrashPoint};
use ext4::{Mount, MountError};
use ext4::rootfs::Ext4Mount;

const ROOT: u32 = 2;
const SECTOR: u32 = 512;
const CHECKSUMMED: &[u8] = include_bytes!("mini.img");
const JOURNALED: &[u8] = include_bytes!("mini-j.img");

/// Leave a freed directory block containing a staged update from its old owner.
fn remove_populated_dir(m: &Mount, parent: u32) -> u64 {
    let dir = m.create_dir(parent, b"old", 0o700, 0, 0).unwrap();
    let block = m.extent_map(dir).unwrap()[0].1;
    m.create_file(dir, b"child", 0o600, 0, 0).unwrap();
    let child = m.unlink(dir, b"child").unwrap();
    m.free_orphan_inode(child.ino).unwrap();
    let removed = m.rmdir(parent, b"old").unwrap();
    m.free_orphan_inode(removed.ino).unwrap();
    block
}

#[test]
fn new_directory_replaces_previous_generation_in_running_transaction() {
    let disk = CrashDisk::new(CHECKSUMMED, SECTOR);
    let m = Mount::open(disk.clone()).unwrap();
    m.begin_batch();
    let parent = m.create_dir(ROOT, b"parent", 0o700, 0, 0).unwrap();
    for _ in 0..4 {
        let freed = remove_populated_dir(&m, parent);
        m.commit_batch().unwrap();
        let dir = m.create_dir(ROOT, b"next", 0o700, 0, 0).unwrap();
        assert_eq!(m.extent_map(dir).unwrap()[0].1, freed, "test must reuse the old directory block");
        let node = m.read_inode(dir).unwrap();
        assert_eq!(m.lookup_in_dir(&node, b"missing"), Err(MountError::NotFound));
        assert_eq!(m.lookup_in_dir(&node, b".."), Ok(ROOT));
        let removed = m.rmdir(ROOT, b"next").unwrap();
        m.free_orphan_inode(removed.ino).unwrap();
        m.commit_batch().unwrap();
    }
}

#[test]
fn replay_restores_new_parent_after_directory_block_reuse() {
    for option in ["data=ordered", "data=writeback", "data=journal"] {
        let disk = CrashDisk::new(JOURNALED, SECTOR);
        let fs = Ext4Mount::open_with_data(disk.clone(), None, option).unwrap();
        let m = &fs.state().mount;
        m.begin_batch();
        let parent = m.create_dir(ROOT, b"parent", 0o700, 0, 0).unwrap();
        let freed = remove_populated_dir(m, parent);
        m.commit_batch().unwrap();
        let dir = m.create_dir(ROOT, b"next", 0o700, 0, 0).unwrap();
        assert_eq!(m.extent_map(dir).unwrap()[0].1, freed);
        let journal = m.extent_map(m.sb.journal_inum).unwrap()[0].1;
        disk.arm(journal * u64::from(m.sb.block_size / SECTOR), CrashPoint::AfterPublish);
        m.commit_batch().unwrap();
        assert!(disk.crashed(), "expected power cut before home checkpoint");
        let restored = Mount::open(CrashDisk::new(&disk.snapshot(), SECTOR)).unwrap();
        assert_eq!(restored.lookup_path(b"/next").unwrap(), dir);
        assert_eq!(restored.lookup_in_dir(&restored.read_inode(dir).unwrap(), b".."), Ok(ROOT), "{option}");
    }
}
