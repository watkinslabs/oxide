//! Validate the `csum` module against mke2fs's own stored checksums
//! in `mini.img` (metadata_csum + metadata_csum_seed + 64bit, 1 KiB
//! blocks, 256-byte inodes). If our crc32c reproduction matches the
//! values mke2fs wrote, the algorithm is Linux-correct and safe to
//! stamp on writes.

extern crate alloc;
use alloc::sync::Arc;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;

const IMAGE: &[u8] = include_bytes!("mini.img");
const SECTOR: u32 = 512;

fn build_disk() -> Arc<dyn BlockDevice> {
    let cap = (IMAGE.len() as u64) / (SECTOR as u64);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: cap as u32,
        buffer: IMAGE.to_vec(), ..Default::default() };
    disk.submit_sync(&mut req).unwrap();
    disk
}

#[test]
fn inode_csum_reproduces_root() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    // Root inode (2) raw bytes; mke2fs stamped checksum 0x3201dd21.
    let (raw, _off) = m.read_inode_bytes(2).unwrap();
    let lo = u16::from_le_bytes([raw[0x7C], raw[0x7D]]);
    let hi = u16::from_le_bytes([raw[0x82], raw[0x83]]);
    let stored = ((hi as u32) << 16) | lo as u32;
    let computed = ext4::csum::inode_csum(&m.sb, 2, &raw);
    assert_eq!(computed, stored, "inode csum matches mke2fs for root inode");
    assert_eq!(stored, 0x3201_dd21, "pinned mke2fs value");
}

#[test]
fn stamp_inode_csum_is_idempotent() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let (mut raw, _off) = m.read_inode_bytes(2).unwrap();
    // Corrupt the stored csum, re-stamp, and confirm it heals back.
    raw[0x7C] ^= 0xFF;
    raw[0x82] ^= 0xFF;
    ext4::csum::stamp_inode_csum(&m.sb, 2, &mut raw);
    let lo = u16::from_le_bytes([raw[0x7C], raw[0x7D]]);
    let hi = u16::from_le_bytes([raw[0x82], raw[0x83]]);
    assert_eq!(((hi as u32) << 16) | lo as u32, 0x3201_dd21);
}

#[test]
fn group_desc_csum_reproduces() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let dsize = ext4::desc_size_for(&m.sb) as usize;
    // Read the GDT block (block 2 for 1 KiB images: sb@blk1, gdt@blk2).
    let gdt = m.read_meta_byte_range(m.gdt_byte_offset(), dsize).unwrap();
    let stored = u16::from_le_bytes([gdt[0x1E], gdt[0x1F]]);
    let computed = ext4::csum::group_desc_csum(&m.sb, 0, &gdt);
    assert_eq!(computed, stored, "bg_checksum matches mke2fs");
    assert_eq!(stored, 0x73ab, "pinned mke2fs value");
}

#[test]
fn block_and_inode_bitmap_csum_reproduce() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let gd = m.group_desc(0).unwrap();
    let bs = m.sb.block_size as usize;
    let bbm = m.read_meta_byte_range(gd.block_bitmap * bs as u64, bs).unwrap();
    let ibm = m.read_meta_byte_range(gd.inode_bitmap * bs as u64, bs).unwrap();
    let bcsum = ext4::csum::bitmap_csum(&m.sb, &bbm, m.sb.blocks_per_group);
    let icsum = ext4::csum::bitmap_csum(&m.sb, &ibm, m.sb.inodes_per_group);
    assert_eq!(bcsum, 0x3e3a_c7e4, "block bitmap csum matches dumpe2fs");
    assert_eq!(icsum, 0x3af8_2299, "inode bitmap csum matches dumpe2fs");
}

#[test]
fn superblock_csum_reproduces() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let sb_bytes = m.read_meta_byte_range(1024, 1024).unwrap();
    let stored = u32::from_le_bytes([sb_bytes[0x3FC], sb_bytes[0x3FD], sb_bytes[0x3FE], sb_bytes[0x3FF]]);
    assert_eq!(ext4::csum::superblock_csum(&sb_bytes), stored, "s_checksum matches mke2fs");
}

#[test]
fn dirent_csum_reproduces_root_dir_block() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let root = m.read_inode(2).unwrap();
    let blk = m.read_file_block(&root, 0).unwrap();
    let bs = blk.len();
    let stored = u32::from_le_bytes([blk[bs - 4], blk[bs - 3], blk[bs - 2], blk[bs - 1]]);
    // generation 0 for the root inode (confirmed via debugfs).
    let computed = ext4::csum::dirent_csum(&m.sb, 2, 0, &blk);
    assert_eq!(computed, stored, "dir block tail csum matches mke2fs");
}

#[test]
fn verify_accepts_mke2fs_metadata() {
    // No-false-positives: every metadata_csum structure mke2fs wrote into
    // mini.img must PASS our read-side verify (else wiring verify into the read
    // paths would brick a real image).
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    let dsize = ext4::desc_size_for(&m.sb) as usize;
    let bs = m.sb.block_size as usize;

    // superblock
    let sbb = m.read_meta_byte_range(1024, 1024).unwrap();
    assert!(ext4::csum::verify_superblock_csum(&m.sb, &sbb), "sb csum verifies");
    // group descriptor 0
    let gdt = m.read_meta_byte_range(m.gdt_byte_offset(), dsize).unwrap();
    assert!(ext4::csum::verify_group_desc_csum(&m.sb, 0, &gdt), "gd0 csum verifies");
    // block + inode bitmap (csum stored in the descriptor)
    let gd = m.group_desc(0).unwrap();
    let bbm = m.read_meta_byte_range(gd.block_bitmap * bs as u64, bs).unwrap();
    let ibm = m.read_meta_byte_range(gd.inode_bitmap * bs as u64, bs).unwrap();
    assert!(ext4::csum::verify_block_bitmap_csum(&m.sb, &gdt, &bbm), "block bitmap verifies");
    assert!(ext4::csum::verify_inode_bitmap_csum(&m.sb, &gdt, &ibm), "inode bitmap verifies");
    // root inode
    let (raw, _o) = m.read_inode_bytes(2).unwrap();
    assert!(ext4::csum::verify_inode_csum(&m.sb, 2, &raw), "root inode verifies");
    // root directory block tail
    let root = m.read_inode(2).unwrap();
    let (_g, gen) = m.inode_flags_gen(2).unwrap();
    let blk = m.read_file_block(&root, 0).unwrap();
    assert!(ext4::csum::verify_dirent_tail(&m.sb, 2, gen, &blk), "root dir tail verifies");
}

#[test]
fn verify_rejects_corruption() {
    let disk = build_disk();
    let m = ext4::Mount::open(disk).unwrap();
    // inode: flip a covered byte (i_block region), csum field untouched → fail.
    let (mut raw, _o) = m.read_inode_bytes(2).unwrap();
    raw[0x30] ^= 0xFF;
    assert!(!ext4::csum::verify_inode_csum(&m.sb, 2, &raw), "corrupted inode rejected");
    // superblock: flip a covered byte.
    let mut sbb = m.read_meta_byte_range(1024, 1024).unwrap();
    sbb[0x100] ^= 0xFF;
    assert!(!ext4::csum::verify_superblock_csum(&m.sb, &sbb), "corrupted sb rejected");
    // group desc: flip a covered byte (not bg_checksum @0x1E).
    let dsize = ext4::desc_size_for(&m.sb) as usize;
    let mut gdt = m.read_meta_byte_range(m.gdt_byte_offset(), dsize).unwrap();
    gdt[0x00] ^= 0xFF;
    assert!(!ext4::csum::verify_group_desc_csum(&m.sb, 0, &gdt), "corrupted gd rejected");
}

#[test]
fn inode_checksum_scope_matches_creator_and_slot_width() {
    use ext4::csum::{stamp_inode_csum, verify_inode_csum};
    use ext4::superblock::{RO_COMPAT_METADATA_CSUM, Superblock};

    let mut super_raw = IMAGE[1024..2048].to_vec();
    let mut sb = Superblock::parse(&super_raw).unwrap();
    let mut raw = [0u8; 256];
    raw[..2].copy_from_slice(&0o100644u16.to_le_bytes());
    raw[0x1a..0x1c].copy_from_slice(&1u16.to_le_bytes());
    raw[0x80] = 32;
    stamp_inode_csum(&sb, 13, &mut raw);
    assert!(verify_inode_csum(&sb, 13, &raw));
    for (byte, bit) in [(0x7c, 1), (0x83, 0x80), (0, 2), (200, 1)] {
        raw[byte] ^= bit;
        assert!(!verify_inode_csum(&sb, 13, &raw));
        raw[byte] ^= bit;
        assert!(verify_inode_csum(&sb, 13, &raw));
    }

    for (width, extra) in [(256, 0), (256, 4), (128, 0)] {
        sb.inode_size = width;
        raw[0x80] = extra;
        raw[0x82..0x84].copy_from_slice(&0xbeefu16.to_le_bytes());
        stamp_inode_csum(&sb, 13, &mut raw);
        assert!(verify_inode_csum(&sb, 13, &raw));
        if extra == 0 { assert_eq!(&raw[0x82..0x84], &0xbeefu16.to_le_bytes()); }
        raw[0x7d] ^= 1;
        assert!(!verify_inode_csum(&sb, 13, &raw));
    }

    super_raw[0x48..0x4c].copy_from_slice(&1u32.to_le_bytes());
    let hurd = Superblock::parse(&super_raw).unwrap();
    let mut disabled = Superblock::parse(&IMAGE[1024..2048]).unwrap();
    disabled.feature_ro_compat &= !RO_COMPAT_METADATA_CSUM;
    for fs in [hurd, disabled] {
        let original = raw;
        assert!(verify_inode_csum(&fs, 13, &raw));
        stamp_inode_csum(&fs, 13, &mut raw);
        assert_eq!(raw, original);
    }
}

#[test]
fn append_and_write_reject_the_same_corrupt_inode_slot() {
    let m = ext4::Mount::open(build_disk()).unwrap();
    let ino = m.create_file(2, b"bad-append-slot", 0o644, 0, 0).unwrap();
    let (good, offset) = m.read_inode_bytes(ino).unwrap();
    let mut bad = good.clone();
    bad[0x08] ^= 1;
    assert!(!ext4::csum::verify_inode_csum(&m.sb, ino, &bad));
    let free = m.state_free_blocks();
    let map = m.extent_map(ino).unwrap();
    m.metadata_write(offset, &bad).unwrap();
    let data = vec![0x61; m.sb.block_size as usize];
    assert_eq!(m.append_block(ino, &data), Err(ext4::MountError::BadChecksum));
    assert_eq!(m.write_at(ino, 0, &data), Err(ext4::MountError::BadChecksum));
    assert_eq!(m.read_inode_bytes(ino).unwrap().0, bad, "rejection cannot heal or overwrite the corrupt slot");
    assert_eq!(m.state_free_blocks(), free);
    m.metadata_write(offset, &good).unwrap();
    assert_eq!(m.extent_map(ino).unwrap(), map);
}
