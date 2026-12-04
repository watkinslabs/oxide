//! Online resize qualification over a real ext4 image and independent e2fsck.

extern crate alloc;
mod common;

use block::{BlockDevice, BlockRequest, MemDisk};
use common::crash::{CrashDisk, CrashPoint};
use std::process::Command;

const IMAGE: &[u8] = include_bytes!("mini.img");
const JOURNAL_IMAGE: &[u8] = include_bytes!("mini-j.img");
const SECTOR: u32 = 512;

#[test]
fn partial_final_group_extension_is_remountable_and_e2fsck_clean() {
    let image_sectors = IMAGE.len() as u64 / u64::from(SECTOR);
    let disk = MemDisk::<sync::TaskList>::new(SECTOR, image_sectors + 256);
    disk.submit_sync(&mut BlockRequest::new_write(
        0, image_sectors as u32, IMAGE.to_vec())).unwrap();
    let mount = ext4::Mount::open(disk.clone()).unwrap();
    let target = mount.blocks_count() + 32;
    mount.group_extend(target).unwrap();
    drop(mount);

    let reopened = ext4::Mount::open(disk.clone()).unwrap();
    assert_eq!(reopened.blocks_count(), target);
    drop(reopened);

    let mut read = BlockRequest::new_read(0, disk.capacity_blocks() as u32, SECTOR);
    disk.submit_sync(&mut read).unwrap();
    assert_eq!(common::fsck::e2fsck_clean(&read.buffer), Some(true));
}

#[test]
fn added_group_is_remountable_and_offline_clean() {
    let image_sectors = IMAGE.len() as u64 / u64::from(SECTOR);
    let disk = MemDisk::<sync::TaskList>::new(SECTOR, (8193 + 8192) * 2);
    disk.submit_sync(&mut BlockRequest::new_write(
        0, image_sectors as u32, IMAGE.to_vec())).unwrap();
    let mount = ext4::Mount::open(disk.clone()).unwrap();
    mount.group_extend(8193).unwrap();
    mount.group_add(vfs::Ext4NewGroupInput { group: 1, block_bitmap: 8202,
        inode_bitmap: 8203, inode_table: 8204, blocks_count: 8192,
        reserved_blocks: 0 }).unwrap();
    drop(mount);

    let reopened = ext4::Mount::open(disk.clone()).unwrap();
    assert_eq!(reopened.blocks_count(), 16385);
    assert_eq!(reopened.group_count(), 2);
    drop(reopened);

    let mut read = BlockRequest::new_read(0, disk.capacity_blocks() as u32, SECTOR);
    disk.submit_sync(&mut read).unwrap();
    assert_eq!(common::fsck::e2fsck_clean(&read.buffer), Some(true));
}

#[test]
fn resize_fs_extends_then_adds_a_partial_group() {
    let image_sectors = IMAGE.len() as u64 / u64::from(SECTOR);
    let disk = MemDisk::<sync::TaskList>::new(SECTOR, 9000 * 2);
    disk.submit_sync(&mut BlockRequest::new_write(
        0, image_sectors as u32, IMAGE.to_vec())).unwrap();
    let mount = ext4::Mount::open(disk.clone()).unwrap();
    mount.resize_fs(9000).unwrap();
    assert_eq!(mount.blocks_count(), 9000);
    assert_eq!(mount.group_count(), 2);
    drop(mount);

    let mut read = BlockRequest::new_read(0, disk.capacity_blocks() as u32, SECTOR);
    disk.submit_sync(&mut read).unwrap();
    assert_eq!(common::fsck::e2fsck_clean(&read.buffer), Some(true));
}

#[test]
fn descriptor_block_growth_is_offline_clean() {
    let image_sectors = IMAGE.len() as u64 / u64::from(SECTOR);
    let target = 1 + 17 * 8192;
    let disk = MemDisk::<sync::TaskList>::new(SECTOR, target * 2);
    disk.submit_sync(&mut BlockRequest::new_write(
        0, image_sectors as u32, IMAGE.to_vec())).unwrap();
    let mount = ext4::Mount::open(disk.clone()).unwrap();
    mount.resize_fs(target).unwrap();
    drop(mount);

    let mut read = BlockRequest::new_read(0, disk.capacity_blocks() as u32, SECTOR);
    disk.submit_sync(&mut read).unwrap();
    assert_eq!(common::fsck::e2fsck_clean(&read.buffer), Some(true));
}

#[test]
fn meta_bg_descriptor_growth_is_offline_clean() {
    if Command::new("mke2fs").arg("-V").output().is_err() { return; }
    let path = std::env::temp_dir().join(format!("oxide-ext4-resize-meta-{}", std::process::id()));
    let initial = 1 + 16 * 1024;
    let target = 1 + 17 * 1024;
    let file = std::fs::File::create(&path).unwrap();
    file.set_len(initial * 1024).unwrap();
    drop(file);
    let output = Command::new("mke2fs").args(["-q", "-F", "-t", "ext4", "-b", "1024",
        "-g", "1024", "-N", "2048", "-I", "256", "-m", "0", "-O",
        "none,extent,64bit,filetype,metadata_csum,meta_bg,sparse_super,flex_bg,^resize_inode",
        "-G", "16", "-E", "lazy_itable_init=0,lazy_journal_init=0"])
        .arg(&path).output().unwrap();
    assert!(output.status.success(), "mke2fs: {}", String::from_utf8_lossy(&output.stderr));
    let image = std::fs::read(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    let disk = MemDisk::<sync::TaskList>::new(SECTOR, target * 2);
    disk.submit_sync(&mut BlockRequest::new_write(0, (image.len() / 512) as u32, image)).unwrap();
    let mount = ext4::Mount::open(disk.clone()).unwrap();
    mount.resize_fs(target).unwrap();
    drop(mount);
    let mut read = BlockRequest::new_read(0, disk.capacity_blocks() as u32, SECTOR);
    disk.submit_sync(&mut read).unwrap();
    assert_eq!(common::fsck::e2fsck_clean(&read.buffer), Some(true));
}

#[test]
fn journaled_resize_reopens_and_is_offline_clean() {
    let image_sectors = JOURNAL_IMAGE.len() as u64 / u64::from(SECTOR);
    let disk = MemDisk::<sync::TaskList>::new(SECTOR, 9000 * 2);
    disk.submit_sync(&mut BlockRequest::new_write(
        0, image_sectors as u32, JOURNAL_IMAGE.to_vec())).unwrap();
    let mount = ext4::Mount::open(disk.clone()).unwrap();
    mount.resize_fs(9000).unwrap();
    drop(mount);
    let reopened = ext4::Mount::open(disk.clone()).unwrap();
    assert_eq!(reopened.blocks_count(), 9000);
    drop(reopened);
    let mut read = BlockRequest::new_read(0, disk.capacity_blocks() as u32, SECTOR);
    disk.submit_sync(&mut read).unwrap();
    assert_eq!(common::fsck::e2fsck_clean(&read.buffer), Some(true));
}

#[test]
fn namespace_creation_consumes_added_inode_space() {
    let image_sectors = IMAGE.len() as u64 / u64::from(SECTOR);
    let disk = MemDisk::<sync::TaskList>::new(SECTOR, (8193 + 8192) * 2);
    disk.submit_sync(&mut BlockRequest::new_write(
        0, image_sectors as u32, IMAGE.to_vec())).unwrap();
    let mount = ext4::Mount::open(disk.clone()).unwrap();
    let reserved: Vec<_> = (0..116).map(|_| mount.alloc_inode(0).unwrap()).collect();
    mount.resize_fs(8193 + 8192).unwrap();
    let last = mount.create_file(2, b"grown-added-group", 0o644, 0, 0).unwrap();
    assert!(last > 128);
    for ino in reserved { mount.free_inode(ino).unwrap(); }
    drop(mount);
    let mut read = BlockRequest::new_read(0, disk.capacity_blocks() as u32, SECTOR);
    disk.submit_sync(&mut read).unwrap();
    assert_eq!(common::fsck::e2fsck_clean(&read.buffer), Some(true));
}

#[test]
fn committed_resize_replays_and_retry_finishes_target() {
    let disk = CrashDisk::new_with_capacity(JOURNAL_IMAGE, SECTOR, 9000 * 2);
    let fs = ext4::rootfs::Ext4Mount::open_with_data(disk.clone(), None, "data=ordered").unwrap();
    let mount = &fs.state().mount;
    mount.commit_batch().unwrap();
    let journal = mount.extent_map(mount.sb.journal_inum).unwrap()[0].1;
    disk.arm(journal * u64::from(mount.sb.block_size / SECTOR), CrashPoint::AfterPublish);
    let resize = mount.resize_fs(9000);
    assert!(disk.crashed(), "resize transaction reached the durable journal publish boundary");
    let crashed = disk.snapshot();
    drop(fs);

    let recovered_disk = CrashDisk::new(&crashed, SECTOR);
    let recovered = ext4::Mount::open(recovered_disk.clone()).unwrap();
    assert_eq!(recovered.blocks_count(), 8193,
        "replay restores the committed first resize step before any home checkpoint; resize={resize:?}");
    recovered.resize_fs(9000).unwrap();
    assert_eq!(recovered.blocks_count(), 9000);
    drop(recovered);
    assert_eq!(common::fsck::e2fsck_clean(&recovered_disk.snapshot()), Some(true));
}
