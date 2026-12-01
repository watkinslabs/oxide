extern crate alloc;
mod common;
#[path = "quota_cleanup_failures_image/abort.rs"]
mod abort;

use alloc::string::String;
use alloc::sync::Arc;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use vfs::fs::FileSystem;
use vfs::{Kqid, SuperBlock};

const SECTOR: u32 = 512;

fn shared_disk_from(image: Vec<u8>) -> Arc<dyn BlockDevice> {
    let cap = (image.len() as u64) / (SECTOR as u64);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest { op: BlockOp::Write, start_block: 0, len_blocks: cap as u32, buffer: image, ..Default::default() };
    disk.submit_sync(&mut req).expect("seed memdisk");
    disk
}

fn seeded_quota_disk() -> Arc<dyn BlockDevice> {
    shared_disk_from(common::project_quota::image())
}

fn mount_result(disk: Arc<dyn BlockDevice>) -> vfs::KResult<(Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>)> {
    let m = ext4::rootfs::Ext4Mount::open(disk).expect("Ext4Mount::open");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb_result(fs, root, 0xE471_F1A6, String::from("ext4"))?;
    Ok((m, sb))
}

#[path = "quota_cleanup_failures_image/tree.rs"]
mod tree;


fn assert_inode_quota_unchanged_after_cleanup_abort(
    m: &ext4::rootfs::Ext4Mount, sb: &SuperBlock, qid: Kqid,
    ino: u32, before_free: u64, before_raw: &ext4::Inode, before_q: u64,
) {
    assert_eq!(m.state().mount.state_free_blocks(), before_free);
    let after_raw = m.state().mount.read_inode(ino).expect("raw after");
    assert_eq!(after_raw.i_blocks, before_raw.i_blocks);
    assert_eq!(after_raw.size, before_raw.size);
    assert_eq!(vfs::quota_getquota(sb, qid).expect("quota after").dqb_curspace, before_q);
}

#[test]
fn inline_write_cleanup_free_failure_preserves_original_error_and_quota() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/inline-cleanup-free-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    sb.sync_fs(true).expect("checkpoint preparation before fault injection");
    let before_free = m.state().mount.state_free_blocks();
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");

    let baseline = abort::snapshot(&disk);
    abort::check_media(&baseline, ino);
    m.state().mount.fail_next_data_write_for_tests();
    m.state().mount.fail_next_free_block_for_tests();
    let err = m.state().mount.write_at(ino, 0, &vec![0xA6; bs as usize]).expect_err("data write fails");

    assert!(matches!(err, ext4::MountError::BlockIo));
    abort::assert_aborted_durable_baseline(&disk, &baseline, &m, &sb, qid, ino, before_free, &before_raw, before_q.dqb_curspace);
}

#[test]
fn append_inline_cleanup_free_failure_preserves_original_error_and_quota() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/append-inline-cleanup-free-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as usize;

    sb.sync_fs(true).expect("checkpoint preparation before fault injection");
    let before_free = m.state().mount.state_free_blocks();
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");

    let baseline = abort::snapshot(&disk);
    abort::check_media(&baseline, ino);
    m.state().mount.fail_next_data_write_for_tests();
    m.state().mount.fail_next_free_block_for_tests();
    let err = m.state().mount.append_block(ino, &vec![0xB1; bs]).expect_err("append data write fails");

    assert!(matches!(err, ext4::MountError::BlockIo));
    abort::assert_aborted_durable_baseline(&disk, &baseline, &m, &sb, qid, ino, before_free, &before_raw, before_q.dqb_curspace);
}

#[test]
fn append_external_cleanup_free_failure_preserves_original_error_and_quota() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/append-external-cleanup-free-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    for lb in [0u64, 2, 4, 6, 8] {
        m.state().mount.write_at(ino, lb * bs, &[0xC1]).expect("seed sparse extents");
    }
    let seeded = m.state().mount.read_inode(ino).expect("raw seeded");
    assert_eq!(ext4::parse_extent_header(&seeded.i_block).expect("extent header").depth, 1);

    sb.sync_fs(true).expect("checkpoint preparation before fault injection");
    let before_free = m.state().mount.state_free_blocks();
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");

    let baseline = abort::snapshot(&disk);
    abort::check_media(&baseline, ino);
    m.state().mount.fail_next_data_write_for_tests();
    m.state().mount.fail_next_free_block_for_tests();
    let err = m.state().mount.append_block(ino, &vec![0xC2; bs as usize]).expect_err("append data write fails");

    assert!(matches!(err, ext4::MountError::BlockIo));
    abort::assert_aborted_durable_baseline(&disk, &baseline, &m, &sb, qid, ino, before_free, &before_raw, before_q.dqb_curspace);
}

#[test]
fn append_inline_inode_failure_cleanup_free_failure_preserves_quota() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/append-inline-inode-cleanup-free-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as usize;

    sb.sync_fs(true).expect("checkpoint preparation before fault injection");
    let before_free = m.state().mount.state_free_blocks();
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");

    let baseline = abort::snapshot(&disk);
    abort::check_media(&baseline, ino);
    m.state().mount.fail_next_inode_write_for_tests();
    m.state().mount.fail_next_free_block_for_tests();
    let err = m.state().mount.append_block(ino, &vec![0xD1; bs]).expect_err("inode write fails");

    assert!(matches!(err, ext4::MountError::BlockIo));
    abort::assert_aborted_durable_baseline(&disk, &baseline, &m, &sb, qid, ino, before_free, &before_raw, before_q.dqb_curspace);
}

#[test]
fn append_inline_promotion_inode_failure_cleanup_free_failure_preserves_quota() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/append-promotion-inode-cleanup-free-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    for lb in [0u64, 2, 4, 6] {
        m.state().mount.write_at(ino, lb * bs, &[0xD2]).expect("seed sparse extents");
    }
    let seeded = m.state().mount.read_inode(ino).expect("raw seeded");
    assert_eq!(ext4::parse_extent_header(&seeded.i_block).expect("extent header").depth, 0);

    sb.sync_fs(true).expect("checkpoint preparation before fault injection");
    let before_free = m.state().mount.state_free_blocks();
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");

    let baseline = abort::snapshot(&disk);
    abort::check_media(&baseline, ino);
    m.state().mount.fail_next_inode_write_for_tests();
    m.state().mount.fail_next_free_block_for_tests();
    let err = m.state().mount.append_block(ino, &vec![0xD3; bs as usize]).expect_err("inode write fails");

    assert!(matches!(err, ext4::MountError::BlockIo));
    abort::assert_aborted_durable_baseline(&disk, &baseline, &m, &sb, qid, ino, before_free, &seeded, before_q.dqb_curspace);
}

#[test]
fn append_external_inode_failure_cleanup_free_failure_preserves_quota_and_tree() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/append-external-inode-cleanup-free-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    for lb in [0u64, 2, 4, 6, 8] {
        m.state().mount.write_at(ino, lb * bs, &[0xD4]).expect("seed sparse extents");
    }
    let seeded = m.state().mount.read_inode(ino).expect("raw seeded");
    assert_eq!(ext4::parse_extent_header(&seeded.i_block).expect("extent header").depth, 1);

    sb.sync_fs(true).expect("checkpoint preparation before fault injection");
    let before_free = m.state().mount.state_free_blocks();
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");

    let baseline = abort::snapshot(&disk);
    abort::check_media(&baseline, ino);
    m.state().mount.fail_next_inode_write_for_tests();
    m.state().mount.fail_next_free_block_for_tests();
    let err = m.state().mount.append_block(ino, &vec![0xD5; bs as usize]).expect_err("inode write fails");

    assert!(matches!(err, ext4::MountError::BlockIo));
    abort::assert_aborted_durable_baseline(&disk, &baseline, &m, &sb, qid, ino, before_free, &seeded, before_q.dqb_curspace);
}

#[test]
fn external_leaf_split_inode_failure_cleanup_free_failure_preserves_quota_and_tree() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/leaf-split-inode-cleanup-free-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    let next = tree::fill_rightmost_leaf(&disk, &m, ino, 1, false);
    let seeded = m.state().mount.read_inode(ino).expect("raw seeded");
    assert_eq!(ext4::parse_extent_header(&seeded.i_block).expect("extent header").depth, 1);

    sb.sync_fs(true).expect("checkpoint preparation before fault injection");
    let before_free = m.state().mount.state_free_blocks();
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");

    let baseline = abort::snapshot(&disk);
    abort::check_media(&baseline, ino);
    m.state().mount.fail_next_inode_write_for_tests();
    m.state().mount.fail_next_free_block_for_tests();
    let err = m.state().mount.write_at(ino, next * bs, &[0xD7]).expect_err("inode write fails");

    assert!(matches!(err, ext4::MountError::BlockIo));
    abort::assert_aborted_durable_baseline(&disk, &baseline, &m, &sb, qid, ino, before_free, &seeded, before_q.dqb_curspace);
}

#[test]
fn inline_promotion_metadata_failure_cleanup_free_failure_preserves_quota() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/promotion-metadata-cleanup-free-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    for lb in [0u64, 2, 4, 6] {
        m.state().mount.write_at(ino, lb * bs, &[0xE1]).expect("seed inline sparse extents");
    }
    sb.sync_fs(true).expect("checkpoint preparation before fault injection");
    let before_free = m.state().mount.state_free_blocks();
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    assert_eq!(ext4::parse_extent_header(&before_raw.i_block).expect("extent header").depth, 0);

    let baseline = abort::snapshot(&disk);
    abort::check_media(&baseline, ino);
    m.state().mount.fail_next_extent_block_write_for_tests();
    m.state().mount.fail_next_free_block_for_tests();
    let err = m.state().mount.write_at(ino, 8 * bs, &[0xE2]).expect_err("metadata write fails");

    assert!(matches!(err, ext4::MountError::BlockIo));
    abort::assert_aborted_durable_baseline(&disk, &baseline, &m, &sb, qid, ino, before_free, &before_raw, before_q.dqb_curspace);
}

#[test]
fn fallocate_partial_alloc_failure_cleanup_free_failure_preserves_quota() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/fallocate-partial-cleanup-free-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    sb.sync_fs(true).expect("checkpoint preparation before fault injection");
    let before_free = m.state().mount.state_free_blocks();
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");

    abort::check_media(&abort::snapshot(&disk), ino);
    m.state().mount.fail_alloc_block_after_for_tests(1);
    m.state().mount.fail_next_free_block_for_tests();
    let err = m.state().mount.fallocate_inode(ino, 0, bs * 2, false).expect_err("second allocation fails");

    assert!(matches!(err, ext4::MountError::BlockIo));
    assert_inode_quota_unchanged_after_cleanup_abort(&m, &sb, qid, ino, before_free, &before_raw, before_q.dqb_curspace);
    sb.sync_fs(true).expect("recoverable failure must leave journal admission open");
}

#[test]
fn external_leaf_split_metadata_failure_cleanup_free_failure_preserves_quota_and_tree() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/leaf-split-cleanup-free-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    let next = tree::fill_rightmost_leaf(&disk, &m, ino, 1, false);
    let seeded = m.state().mount.read_inode(ino).expect("raw seeded");
    assert_eq!(ext4::parse_extent_header(&seeded.i_block).expect("extent header").depth, 1);

    sb.sync_fs(true).expect("checkpoint preparation before fault injection");
    let before_free = m.state().mount.state_free_blocks();
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");

    let baseline = abort::snapshot(&disk);
    abort::check_media(&baseline, ino);
    m.state().mount.fail_extent_block_write_after_for_tests(1);
    m.state().mount.fail_next_free_block_for_tests();
    let err = m.state().mount.write_at(ino, next * bs, &[0xF2]).expect_err("left metadata rewrite fails");

    assert!(matches!(err, ext4::MountError::BlockIo));
    abort::assert_aborted_durable_baseline(&disk, &baseline, &m, &sb, qid, ino, before_free, &before_raw, before_q.dqb_curspace);
}

#[test]
fn depth_two_metadata_failure_cleanup_free_failure_preserves_quota_and_tree() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/depth-two-cleanup-free-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    let next = tree::fill_rightmost_leaf(&disk, &m, ino, 2, false);
    let seeded = m.state().mount.read_inode(ino).expect("raw seeded");

    sb.sync_fs(true).expect("checkpoint preparation before fault injection");
    let before_free = m.state().mount.state_free_blocks();
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");

    let baseline = abort::snapshot(&disk);
    abort::check_media(&baseline, ino);
    m.state().mount.fail_extent_block_write_after_for_tests(2);
    m.state().mount.fail_next_free_block_for_tests();
    let err = m.state().mount.write_at(ino, next * bs, &[0xA3]).expect_err("depth-two metadata write fails");

    assert!(matches!(err, ext4::MountError::BlockIo));
    abort::assert_aborted_durable_baseline(&disk, &baseline, &m, &sb, qid, ino, before_free, &seeded, before_q.dqb_curspace);
}

#[test]
fn punch_rebuild_metadata_failure_frees_replacement_leaf_and_preserves_quota_and_tree() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/punch-rebuild-metadata-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    for lb in [0u64, 2, 4, 6, 8, 10] {
        m.state().mount.write_at(ino, lb * bs, &[0xF3]).expect("seed external sparse extents");
    }
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    assert_eq!(ext4::parse_extent_header(&before_raw.i_block).expect("extent header").depth, 1);
    sb.sync_fs(true).expect("checkpoint preparation before fault injection");
    let before_free = m.state().mount.state_free_blocks();
    let before_map = m.state().mount.extent_map(ino).expect("extent map before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");

    abort::check_media(&abort::snapshot(&disk), ino);
    m.state().mount.fail_next_extent_block_write_for_tests();
    let err = m.state().mount.punch_hole_inode(ino, 4 * bs, bs).expect_err("replacement leaf write fails");

    assert!(matches!(err, ext4::MountError::BlockIo));
    assert_eq!(m.state().mount.state_free_blocks(), before_free);
    let after_raw = m.state().mount.read_inode(ino).expect("raw after");
    assert_eq!(after_raw.i_blocks, before_raw.i_blocks);
    assert_eq!(after_raw.size, before_raw.size);
    assert_eq!(vfs::quota_getquota(&sb, qid).expect("quota after").dqb_curspace, before_q.dqb_curspace);
    assert_eq!(m.state().mount.extent_map(ino).expect("extent map after"), before_map);
    sb.sync_fs(true).expect("recoverable failure must leave journal admission open");
}

#[test]
fn external_truncate_inode_failure_after_node_write_preserves_quota_and_tree() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/truncate-external-node-write-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    for lb in [0u64, 2, 4, 6, 8] {
        m.state().mount.write_at(ino, lb * bs, &[0xF4]).expect("seed external sparse extents");
    }
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    assert_eq!(ext4::parse_extent_header(&before_raw.i_block).expect("extent header").depth, 1);
    sb.sync_fs(true).expect("checkpoint preparation before fault injection");
    let before_free = m.state().mount.state_free_blocks();
    let before_map = m.state().mount.extent_map(ino).expect("extent map before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");

    abort::check_media(&abort::snapshot(&disk), ino);
    m.state().mount.fail_next_inode_write_for_tests();
    let err = m.state().mount.truncate_inode(ino, 7 * bs).expect_err("inode write fails after node update is staged");

    assert!(matches!(err, ext4::MountError::BlockIo));
    assert_eq!(m.state().mount.state_free_blocks(), before_free);
    let after_raw = m.state().mount.read_inode(ino).expect("raw after");
    assert_eq!(after_raw.i_blocks, before_raw.i_blocks);
    assert_eq!(after_raw.size, before_raw.size);
    assert_eq!(vfs::quota_getquota(&sb, qid).expect("quota after").dqb_curspace, before_q.dqb_curspace);
    assert_eq!(m.state().mount.extent_map(ino).expect("extent map after"), before_map);
    sb.sync_fs(true).expect("recoverable failure must leave journal admission open");
}
