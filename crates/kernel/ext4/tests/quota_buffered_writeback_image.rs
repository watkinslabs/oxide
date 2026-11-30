extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use vfs::fs::FileSystem;
use vfs::{Kqid, MemDqblk, SuperBlock};

const IMAGE: &[u8] = include_bytes!("mini-j.img");
const SECTOR: u32 = 512;
const EXT4_SUPERBLOCK_OFFSET: usize = 1024;
const EXT4_RO_COMPAT_OFF: usize = EXT4_SUPERBLOCK_OFFSET + 0x64;
const EXT4_PRJ_QUOTA_INUM_OFF: usize = EXT4_SUPERBLOCK_OFFSET + ext4::superblock::SB_OFF_PRJ_QUOTA_INUM;
const EXT4_FEATURE_RO_COMPAT_QUOTA: u32 = 0x0100;
const EXT4_FEATURE_RO_COMPAT_PROJECT: u32 = ext4::superblock::RO_COMPAT_PROJECT;
const HELLO_INO: u32 = 12;
const PRJ_MAGIC: u32 = 0xd9c0_3f14;
const V2_VERSION_V1: u32 = 1;

fn shared_disk_from(image: Vec<u8>) -> Arc<dyn BlockDevice> {
    let cap = (image.len() as u64) / (SECTOR as u64);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest { op: BlockOp::Write, start_block: 0, len_blocks: cap as u32, buffer: image, ..Default::default() };
    disk.submit_sync(&mut req).expect("seed memdisk");
    disk
}

fn patch_u32(disk: &Arc<dyn BlockDevice>, offset: usize, value: u32) {
    let start_block = (offset / SECTOR as usize) as u64;
    let in_block = offset % SECTOR as usize;
    let mut buffer = vec![0u8; SECTOR as usize];
    let mut req = BlockRequest { op: BlockOp::Read, start_block, len_blocks: 1, buffer, ..Default::default() };
    disk.submit_sync(&mut req).expect("read fixture sector");
    buffer = req.buffer;
    buffer[in_block..in_block + 4].copy_from_slice(&value.to_le_bytes());
    let mut req = BlockRequest { op: BlockOp::Write, start_block, len_blocks: 1, buffer, ..Default::default() };
    disk.submit_sync(&mut req).expect("write fixture sector");
}

fn empty_project_quota_file() -> Vec<u8> {
    let mut q = vec![0u8; 2048];
    q[0..4].copy_from_slice(&PRJ_MAGIC.to_le_bytes());
    q[4..8].copy_from_slice(&V2_VERSION_V1.to_le_bytes());
    q[20..24].copy_from_slice(&2u32.to_le_bytes());
    q
}

fn seeded_quota_disk() -> Arc<dyn BlockDevice> {
    let disk = shared_disk_from(IMAGE.to_vec());
    let m = ext4::rootfs::Ext4Mount::open(disk.clone()).expect("seed Ext4Mount::open");
    m.state().mount.write_at(HELLO_INO, 0, &empty_project_quota_file()).expect("seed quota file");
    drop(m);
    patch_u32(&disk, EXT4_RO_COMPAT_OFF, EXT4_FEATURE_RO_COMPAT_QUOTA | EXT4_FEATURE_RO_COMPAT_PROJECT);
    patch_u32(&disk, EXT4_PRJ_QUOTA_INUM_OFF, HELLO_INO);
    disk
}

fn mount_result(disk: Arc<dyn BlockDevice>) -> vfs::KResult<(Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>)> {
    let m = ext4::rootfs::Ext4Mount::open(disk).expect("Ext4Mount::open");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb_result(fs, root, 0xE471_B6F0, String::from("ext4"))?;
    Ok((m, sb))
}

fn quota_space_matches_i_blocks(m: &ext4::rootfs::Ext4Mount, sb: &SuperBlock, ino: u32, qid: Kqid) -> u64 {
    let raw = m.state().mount.read_inode(ino).expect("read raw inode");
    let q = vfs::quota_getquota(sb, qid).expect("quota record");
    assert_eq!(q.dqb_curspace, raw.i_blocks as u64 * 512);
    q.dqb_curspace
}

#[test]
fn buffered_writeback_charges_project_quota_on_success() {
    common::boot_hosted_pmm();
    let (m, sb) = mount_result(seeded_quota_disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/buffered-writeback-success.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as usize;
    let file = m.state().wrap_file(ino).expect("wrap file");

    assert_eq!(file.write(0, &vec![0x41; bs]).expect("buffered write"), bs);
    file.i_mapping().expect("mapping").writeback().expect("writeback");

    let raw = m.state().mount.read_inode(ino).expect("raw after writeback");
    assert_eq!(raw.size, bs as u64);
    assert_eq!(quota_space_matches_i_blocks(&m, &sb, ino, qid), raw.i_blocks as u64 * 512);
}

#[test]
fn buffered_writeback_edquot_leaves_disk_and_quota_unchanged() {
    common::boot_hosted_pmm();
    let (m, sb) = mount_result(seeded_quota_disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/buffered-writeback-edquot.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as usize;
    let before_free = m.state().mount.state_free_blocks();
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    vfs::quota_setquota(&sb, qid, MemDqblk {
        dqb_bhardlimit: 1, dqb_ihardlimit: 100,
        dqb_curspace: before_q.dqb_curspace, dqb_curinodes: before_q.dqb_curinodes,
        ..MemDqblk::new()
    }).expect("set hardlimit");
    vfs::quota_enable_limits(&sb, vfs::QuotaType::Project).expect("enable limits");

    let file = m.state().wrap_file(ino).expect("wrap file");
    assert_eq!(file.write(0, &vec![0x42; bs]).expect("buffered write"), bs);
    assert_eq!(file.i_mapping().expect("mapping").writeback(), Err(()));

    let after_raw = m.state().mount.read_inode(ino).expect("raw after");
    assert_eq!(m.state().mount.state_free_blocks(), before_free);
    assert_eq!(after_raw.i_blocks, before_raw.i_blocks);
    assert_eq!(after_raw.size, before_raw.size);
    assert_eq!(vfs::quota_getquota(&sb, qid).expect("quota after").dqb_curspace, before_q.dqb_curspace);
}

#[test]
fn buffered_writeback_data_failure_rolls_project_quota_back_and_redirties() {
    common::boot_hosted_pmm();
    let (m, sb) = mount_result(seeded_quota_disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/buffered-writeback-data-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as usize;
    let before_free = m.state().mount.state_free_blocks();
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    let file = m.state().wrap_file(ino).expect("wrap file");

    assert_eq!(file.write(0, &vec![0x43; bs]).expect("buffered write"), bs);
    m.state().mount.fail_next_data_write_for_tests();
    assert_eq!(file.i_mapping().expect("mapping").writeback(), Err(()));
    let failed_raw = m.state().mount.read_inode(ino).expect("raw after failed writeback");
    assert_eq!(m.state().mount.state_free_blocks(), before_free);
    assert_eq!(failed_raw.i_blocks, before_raw.i_blocks);
    assert_eq!(failed_raw.size, before_raw.size);
    assert_eq!(vfs::quota_getquota(&sb, qid).expect("quota after failure").dqb_curspace, before_q.dqb_curspace);

    file.i_mapping().expect("mapping retry").writeback().expect("retry writeback");
    assert!(m.state().mount.state_free_blocks() < before_free);
    assert!(quota_space_matches_i_blocks(&m, &sb, ino, qid) > before_q.dqb_curspace);
}

#[test]
fn buffered_writeback_quota_rollback_dirty_failure_preserves_quota_for_retry() {
    common::boot_hosted_pmm();
    let (m, sb) = mount_result(seeded_quota_disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/buffered-writeback-rollback-dirty.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as usize;
    let before_free = m.state().mount.state_free_blocks();
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    let file = m.state().wrap_file(ino).expect("wrap file");

    assert_eq!(file.write(0, &vec![0x44; bs]).expect("buffered write"), bs);
    m.state().mount.fail_next_data_write_for_tests();
    m.state().mount.fail_quota_mark_dirty_after_for_tests(1);
    assert_eq!(file.i_mapping().expect("mapping").writeback(), Err(()));

    let after_raw = m.state().mount.read_inode(ino).expect("raw after");
    assert_eq!(m.state().mount.state_free_blocks(), before_free);
    assert_eq!(after_raw.i_blocks, before_raw.i_blocks);
    assert_eq!(after_raw.size, before_raw.size);
    assert_eq!(vfs::quota_getquota(&sb, qid).expect("quota after").dqb_curspace, before_q.dqb_curspace);
    file.i_mapping().unwrap().writeback().expect("retry both data and quota writeback");
    assert_eq!(quota_space_matches_i_blocks(&m, &sb, ino, qid), before_q.dqb_curspace + bs as u64);
}
