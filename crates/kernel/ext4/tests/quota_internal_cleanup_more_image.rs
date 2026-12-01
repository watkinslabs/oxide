extern crate alloc;
mod common;
#[path = "quota_cleanup_failures_image/abort.rs"]
mod abort;
#[path = "quota_cleanup_failures_image/tree.rs"]
mod tree;

use alloc::string::String;
use alloc::sync::Arc;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use vfs::fs::FileSystem;
use vfs::{Kqid, SuperBlock};

const SECTOR: u32 = 512;

fn shared_disk_from(image: Vec<u8>) -> Arc<dyn BlockDevice> {
    let blocks = image.len() as u64 / u64::from(SECTOR);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, blocks);
    disk.submit_sync(&mut BlockRequest { op: BlockOp::Write, start_block: 0,
        len_blocks: blocks as u32, buffer: image, ..Default::default() }).unwrap();
    disk
}

fn seeded_quota_disk() -> Arc<dyn BlockDevice> {
    common::project_quota::disk()
}

fn mount_result(disk: Arc<dyn BlockDevice>) -> vfs::KResult<(Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>)> {
    let m = ext4::rootfs::Ext4Mount::open(disk).expect("Ext4Mount::open");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb_result(fs, root, 0xE471_F1A7, String::from("ext4"))?;
    Ok((m, sb))
}

#[test]
fn inline_promotion_inode_failure_second_cleanup_free_failure_preserves_quota() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/internal-cleanup-second-free-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    for lb in [0u64, 2, 4, 6] {
        m.state().mount.write_at(ino, lb * bs, &[0x71]).expect("seed inline sparse extents");
    }
    sb.sync_fs(true).expect("checkpoint valid baseline");
    let before_free = m.state().mount.state_free_blocks();
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_map = m.state().mount.extent_map(ino).expect("extent map before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    let baseline = abort::snapshot(&disk);
    abort::check_media(&baseline, ino);
    assert_eq!(ext4::parse_extent_header(&before_raw.i_block).expect("extent header").depth, 0);

    m.state().mount.fail_next_inode_write_for_tests();
    m.state().mount.fail_free_block_after_for_tests(1);
    let err = m.state().mount.write_at(ino, 8 * bs, &[0x72]).expect_err("inode write fails");

    assert!(matches!(err, ext4::MountError::BlockIo));
    let recovered = abort::assert_aborted_durable_baseline(&disk, &baseline, &m, &sb,
        qid, ino, before_free, &before_raw, before_q.dqb_curspace);
    assert_eq!(recovered.fs.state().mount.extent_map(ino).unwrap(), before_map);
    assert_eq!(ext4::parse_extent_header(&recovered.fs.state().mount.read_inode(ino).unwrap().i_block)
        .unwrap().depth, 0);
}

#[test]
fn external_leaf_first_metadata_failure_cleanup_free_failure_preserves_quota_and_tree() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/leaf-first-metadata-cleanup-free-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    let next = tree::fill_rightmost_leaf(&disk, &m, ino, 1);
    sb.sync_fs(true).expect("checkpoint valid baseline");
    let before_free = m.state().mount.state_free_blocks();
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_map = m.state().mount.extent_map(ino).expect("extent map before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    let baseline = abort::snapshot(&disk);
    abort::check_media(&baseline, ino);
    assert_eq!(ext4::parse_extent_header(&before_raw.i_block).expect("extent header").depth, 1);

    m.state().mount.fail_next_extent_block_write_for_tests();
    m.state().mount.fail_next_free_block_for_tests();
    let err = m.state().mount.write_at(ino, next * bs, &[0x92])
        .expect_err("right leaf metadata write fails");

    assert!(matches!(err, ext4::MountError::BlockIo));
    let recovered = abort::assert_aborted_durable_baseline(&disk, &baseline, &m, &sb,
        qid, ino, before_free, &before_raw, before_q.dqb_curspace);
    assert_eq!(recovered.fs.state().mount.extent_map(ino).unwrap(), before_map);
    assert_eq!(ext4::parse_extent_header(&recovered.fs.state().mount.read_inode(ino).unwrap().i_block)
        .unwrap().depth, 1);
}

fn depth_two_child_metadata_cleanup_failure(successful_writes: u32, path: &[u8], payload: u8) {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(path, 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    let next = tree::fill_rightmost_leaf(&disk, &m, ino, 2);
    sb.sync_fs(true).expect("checkpoint valid baseline");
    let before_free = m.state().mount.state_free_blocks();
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_map = m.state().mount.extent_map(ino).expect("extent map before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    let baseline = abort::snapshot(&disk);
    abort::check_media(&baseline, ino);
    assert_eq!(ext4::parse_extent_header(&before_raw.i_block).expect("extent header").depth, 2);

    m.state().mount.fail_extent_block_write_after_for_tests(successful_writes);
    m.state().mount.fail_next_free_block_for_tests();
    let err = m.state().mount.write_at(ino, next * bs, &[payload])
        .expect_err("depth-two child metadata write fails");

    assert!(matches!(err, ext4::MountError::BlockIo));
    let recovered = abort::assert_aborted_durable_baseline(&disk, &baseline, &m, &sb,
        qid, ino, before_free, &before_raw, before_q.dqb_curspace);
    assert_eq!(recovered.fs.state().mount.extent_map(ino).unwrap(), before_map);
    assert_eq!(ext4::parse_extent_header(&recovered.fs.state().mount.read_inode(ino).unwrap().i_block)
        .unwrap().depth, 2);
}

#[test]
fn depth_two_child_right_metadata_failure_cleanup_free_failure_preserves_quota_and_tree() {
    depth_two_child_metadata_cleanup_failure(
        0,
        b"/depth-two-child-right-write-cleanup-free-fail.txt",
        0xA7,
    );
}

#[test]
fn depth_two_child_left_metadata_failure_cleanup_free_failure_preserves_quota_and_tree() {
    depth_two_child_metadata_cleanup_failure(
        1,
        b"/depth-two-child-left-write-cleanup-free-fail.txt",
        0xA6,
    );
}

enum RootSplitFault {
    Metadata { successful_writes: u32, successful_frees: u32 },
    Allocation { successful_allocations: u32 },
}

fn root_split_cleanup_failure(path: &[u8], payload: u8, fault: RootSplitFault) {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(path, 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    let next = tree::fill_root_and_rightmost_leaf(&disk, &m, ino);
    sb.sync_fs(true).expect("checkpoint valid baseline");
    let before_free = m.state().mount.state_free_blocks();
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_map = m.state().mount.extent_map(ino).expect("extent map before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    let baseline = abort::snapshot(&disk);
    abort::check_media(&baseline, ino);
    let root = ext4::parse_extent_header(&before_raw.i_block).expect("extent header");
    assert_eq!(root.depth, 1);
    assert_eq!(root.entries, root.max);

    match fault {
        RootSplitFault::Metadata { successful_writes, successful_frees } => {
            m.state().mount.fail_extent_block_write_after_for_tests(successful_writes);
            m.state().mount.fail_free_block_after_for_tests(successful_frees);
        }
        RootSplitFault::Allocation { successful_allocations } => {
            m.state().mount.fail_alloc_block_after_for_tests(successful_allocations);
            m.state().mount.fail_next_free_block_for_tests();
        }
    }
    let err = m.state().mount.write_at(ino, next * bs, &[payload])
        .expect_err("root split operation fails");

    assert!(matches!(err, ext4::MountError::BlockIo));
    let recovered = abort::assert_aborted_durable_baseline(&disk, &baseline, &m, &sb,
        qid, ino, before_free, &before_raw, before_q.dqb_curspace);
    assert_eq!(recovered.fs.state().mount.extent_map(ino).unwrap(), before_map);
    let root = recovered.fs.state().mount.read_inode(ino).unwrap();
    let root = ext4::parse_extent_header(&root.i_block).unwrap();
    assert_eq!(root.depth, 1);
    assert_eq!(root.entries, root.max);
}

#[test]
fn inline_root_split_metadata_failure_cleanup_free_failure_preserves_quota_and_tree() {
    root_split_cleanup_failure(
        b"/internal-root-split-cleanup-free-fail.txt",
        0x83,
        RootSplitFault::Metadata { successful_writes: 2, successful_frees: 2 },
    );
}

#[test]
fn inline_root_split_right_alloc_failure_cleanup_free_failure_preserves_quota_and_tree() {
    root_split_cleanup_failure(
        b"/internal-root-split-alloc-cleanup-free-fail.txt",
        0x86,
        RootSplitFault::Allocation { successful_allocations: 1 },
    );
}

#[test]
fn inline_root_split_second_root_alloc_failure_cleanup_free_failure_preserves_quota_and_tree() {
    root_split_cleanup_failure(
        b"/internal-root-split-second-alloc-cleanup-free-fail.txt",
        0x8C,
        RootSplitFault::Allocation { successful_allocations: 2 },
    );
}

#[test]
fn inline_root_split_right_metadata_failure_cleanup_free_failure_preserves_quota_and_tree() {
    root_split_cleanup_failure(
        b"/internal-root-split-right-write-cleanup-free-fail.txt",
        0x89,
        RootSplitFault::Metadata { successful_writes: 3, successful_frees: 0 },
    );
}

enum DepthTwoParentFault {
    Allocation { successful_allocations: u32 },
    Metadata { successful_writes: u32 },
}

fn depth_two_parent_cleanup_failure(path: &[u8], payload: u8, fault: DepthTwoParentFault) {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(path, 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    let next = tree::fill_parent_and_rightmost_leaf(&disk, &m, ino);
    sb.sync_fs(true).expect("checkpoint valid baseline");
    let before_free = m.state().mount.state_free_blocks();
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_map = m.state().mount.extent_map(ino).expect("extent map before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    let baseline = abort::snapshot(&disk);
    abort::check_media(&baseline, ino);

    match fault {
        DepthTwoParentFault::Allocation { successful_allocations } =>
            m.state().mount.fail_alloc_block_after_for_tests(successful_allocations),
        DepthTwoParentFault::Metadata { successful_writes } =>
            m.state().mount.fail_extent_block_write_after_for_tests(successful_writes),
    }
    m.state().mount.fail_next_free_block_for_tests();
    let err = m.state().mount.write_at(ino, next * bs, &[payload])
        .expect_err("depth-two parent operation fails");

    assert!(matches!(err, ext4::MountError::BlockIo));
    let recovered = abort::assert_aborted_durable_baseline(&disk, &baseline, &m, &sb,
        qid, ino, before_free, &before_raw, before_q.dqb_curspace);
    assert!(recovered.disk.capacity_blocks() > 0);
    assert!(recovered.sb.s_dquot.is_enabled(vfs::QuotaType::Project));
    assert_eq!(recovered.fs.state().mount.extent_map(ino).unwrap(), before_map);
    assert_eq!(ext4::parse_extent_header(&recovered.fs.state().mount.read_inode(ino).unwrap().i_block)
        .unwrap().depth, 2);
}

#[test]
fn depth_two_parent_alloc_failure_cleanup_free_failure_preserves_quota_and_tree() {
    depth_two_parent_cleanup_failure(
        b"/depth-two-parent-alloc-cleanup-free-fail.txt",
        0xA4,
        DepthTwoParentFault::Allocation { successful_allocations: 2 },
    );
}

#[test]
fn depth_two_parent_left_metadata_failure_cleanup_free_failure_preserves_quota_and_tree() {
    depth_two_parent_cleanup_failure(
        b"/depth-two-parent-left-write-cleanup-free-fail.txt",
        0xA5,
        DepthTwoParentFault::Metadata { successful_writes: 3 },
    );
}

#[test]
fn depth_two_parent_right_metadata_failure_cleanup_free_failure_preserves_quota_and_tree() {
    depth_two_parent_cleanup_failure(
        b"/depth-two-parent-right-write-cleanup-free-fail.txt",
        0xB3,
        DepthTwoParentFault::Metadata { successful_writes: 2 },
    );
}
