//! Orphan-file geometry and tail admission on independently formatted media.
extern crate alloc;
mod common;

use alloc::sync::Arc;
use block::{BlockDevice, BlockRequest};

const SECTOR: u32 = 512;

fn flip_byte(disk: &Arc<dyn BlockDevice>, byte: u64) {
    let sector = u64::from(SECTOR);
    let mut req = BlockRequest::new_read(byte / sector, 1, SECTOR);
    disk.submit_sync(&mut req).unwrap();
    req.buffer[(byte % sector) as usize] ^= 1;
    let mut write = BlockRequest::new_write(byte / sector, 1, req.buffer);
    disk.submit_sync(&mut write).unwrap();
}

fn first_orphan_block(disk: Arc<dyn BlockDevice>) -> (u64, u64) {
    let m = ext4::Mount::open(disk).unwrap();
    let bs = u64::from(m.sb.block_size);
    let block = m.extent_map(m.sb.orphan_file_inum).unwrap()[0].1;
    (block, bs)
}

#[test]
fn two_mebibyte_orphan_file_is_admitted_at_one_kibibyte_blocks() {
    const IMAGE_BYTES: u64 = 8 * 1024 * 1024;
    const ORPHAN_BLOCKS: u32 = 2048;
    const ORPHAN_BYTES: u64 = 2 * 1024 * 1024;
    let m = ext4::Mount::open(common::orphan_file::build_sized(
        IMAGE_BYTES, Some(ORPHAN_BLOCKS))).unwrap();
    assert_eq!(m.sb.block_size, 1024);
    assert_eq!(m.read_inode(m.sb.orphan_file_inum).unwrap().size, ORPHAN_BYTES);
}

#[test]
fn corrupt_orphan_file_magic_and_checksum_are_rejected() {
    for checksum in [false, true] {
        let disk = common::orphan_file::build();
        let (block, bs) = first_orphan_block(disk.clone());
        flip_byte(&disk, block * bs + bs - if checksum { 4 } else { 8 });
        let result = ext4::Mount::open(disk);
        if checksum { assert!(matches!(result, Err(ext4::MountError::BadChecksum))); }
        else { assert!(matches!(result, Err(ext4::MountError::BadBlock))); }
    }
}
