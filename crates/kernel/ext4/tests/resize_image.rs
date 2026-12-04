//! Online resize qualification over a real ext4 image and independent e2fsck.

extern crate alloc;
mod common;

use block::{BlockDevice, BlockRequest, MemDisk};

const IMAGE: &[u8] = include_bytes!("mini.img");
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
