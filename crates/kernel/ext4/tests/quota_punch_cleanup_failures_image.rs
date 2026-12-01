extern crate alloc;
mod common;
#[path = "quota_cleanup_failures_image/recovery.rs"]
mod recovery;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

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
    common::project_quota::disk()
}

fn mount_result(disk: Arc<dyn BlockDevice>) -> vfs::KResult<(Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>)> {
    let m = ext4::rootfs::Ext4Mount::open(disk).expect("Ext4Mount::open");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb_result(fs, root, 0xE471_F1A6, String::from("ext4"))?;
    Ok((m, sb))
}

#[test]
fn punch_metadata_failure_preserves_quota_and_tree() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/punch-rebuild-cleanup-free-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    for lb in [0u64, 2, 4, 6, 8, 10] {
        m.state().mount.write_at(ino, lb * bs, &[0xF5]).expect("seed external sparse extents");
    }
    sb.sync_fs(true).expect("checkpoint valid baseline");
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    assert_eq!(ext4::parse_extent_header(&before_raw.i_block).expect("extent header").depth, 1);
    let before_free = m.state().mount.state_free_blocks();
    let before_map = m.state().mount.extent_map(ino).expect("extent map before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    let baseline = recovery::snapshot(&disk);
    recovery::check_media(&baseline, ino);

    m.state().mount.fail_next_extent_block_write_for_tests();
    let err = m.state().mount.punch_hole_inode(ino, 4 * bs, bs).expect_err("replacement leaf write fails");

    assert!(matches!(err, ext4::MountError::BlockIo));
    let recovered = recovery::assert_recovered_durable_baseline(&disk, &baseline,
        qid, ino, before_free, &before_raw, before_q.dqb_curspace);
    assert_eq!(recovered.fs.state().mount.extent_map(ino).unwrap(), before_map);
}

#[test]
fn punch_multileaf_second_metadata_failure_preserves_quota_and_tree() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/punch-multileaf-cleanup-free-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;
    let leaf_max = ext4::csum::extent_block_max(&m.state().mount.sb, bs as usize) as u64;

    for n in 0..(leaf_max + 6) {
        m.state().mount.write_at(ino, n * 2 * bs, &[0xE7]).expect("seed sparse extents");
    }
    sb.sync_fs(true).expect("checkpoint valid baseline");
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let root = ext4::parse_extent_header(&before_raw.i_block).expect("extent header");
    assert_eq!(root.depth, 1);
    assert_eq!(root.entries, 2);
    let before_free = m.state().mount.state_free_blocks();
    let before_map = m.state().mount.extent_map(ino).expect("extent map before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    let baseline = recovery::snapshot(&disk);
    recovery::check_media(&baseline, ino);

    let high_start = u64::from(ext4::inode::parse_extent_idx(&before_raw.i_block, &root, 1)
        .expect("second leaf index").block);
    let window_blocks = 8u64;
    let low_start = high_start - window_blocks;
    let end = high_start + window_blocks;

    m.state().mount.fail_extent_block_write_after_for_tests(1);
    let err = m.state().mount.punch_hole_inode(
        ino, low_start * bs, (end - low_start) * bs).expect_err("second leaf window write fails");

    assert!(matches!(err, ext4::MountError::BlockIo));
    let recovered = recovery::assert_recovered_durable_baseline(&disk, &baseline,
        qid, ino, before_free, &before_raw, before_q.dqb_curspace);
    assert_eq!(recovered.fs.state().mount.extent_map(ino).unwrap(), before_map);
}

#[test]
fn punch_free_failure_preserves_quota_and_tree() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/punch-free-fail-tree.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    m.state().mount.write_at(ino, 0, &vec![0xA7; (bs * 5) as usize]).expect("seed file data");
    sb.sync_fs(true).expect("checkpoint valid baseline");
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_free = m.state().mount.state_free_blocks();
    let before_map = m.state().mount.extent_map(ino).expect("extent map before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    let baseline = recovery::snapshot(&disk);
    recovery::check_media(&baseline, ino);

    m.state().mount.fail_next_free_block_for_tests();
    let err = m.state().mount.punch_hole_inode(ino, bs, bs * 2).expect_err("injected block-free failure");

    assert_eq!(err, ext4::MountError::BlockIo);
    assert_eq!(m.state().mount.free_block_failure_count_for_tests(), 1);
    let recovered = recovery::assert_recovered_durable_baseline(&disk, &baseline,
        qid, ino, before_free, &before_raw, before_q.dqb_curspace);
    assert_eq!(recovered.fs.state().mount.extent_map(ino).unwrap(), before_map);
}

#[test]
fn punch_partial_edges_free_failure_preserves_quota_tree_and_zeroed_edges() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/punch-partial-edge-free-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;
    let half = (bs / 2) as usize;

    let mut seeded = Vec::new();
    for byte in [0x11u8, 0x22, 0x33, 0x44] {
        seeded.extend_from_slice(&vec![byte; bs as usize]);
    }
    m.state().mount.write_at(ino, 0, &seeded).expect("seed file data");
    sb.sync_fs(true).expect("checkpoint valid baseline");
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_free = m.state().mount.state_free_blocks();
    let before_map = m.state().mount.extent_map(ino).expect("extent map before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    let baseline = recovery::snapshot(&disk);
    recovery::check_media(&baseline, ino);

    m.state().mount.fail_next_free_block_for_tests();
    let err = m.state().mount.punch_hole_inode(ino, bs / 2, bs * 2).expect_err("whole-block free fails");

    assert_eq!(err, ext4::MountError::BlockIo);
    assert_eq!(m.state().mount.free_block_failure_count_for_tests(), 1);
    let recovered = recovery::assert_recovered_durable_baseline(&disk, &baseline,
        qid, ino, before_free, &before_raw, before_q.dqb_curspace);
    assert_eq!(recovered.fs.state().mount.extent_map(ino).unwrap(), before_map);
    let after = recovered.fs.state().read_full_file(ino).expect("file after failed punch");
    assert_eq!(&after[..half], &seeded[..half]);
    assert!(after[half..bs as usize].iter().all(|&b| b == 0));
    assert_eq!(&after[bs as usize..(bs * 2) as usize], &seeded[bs as usize..(bs * 2) as usize]);
    assert!(after[(bs * 2) as usize..(bs * 2) as usize + half].iter().all(|&b| b == 0));
    assert_eq!(&after[(bs * 2) as usize + half..], &seeded[(bs * 2) as usize + half..]);
}
