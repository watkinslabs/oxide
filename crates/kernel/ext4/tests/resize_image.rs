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
