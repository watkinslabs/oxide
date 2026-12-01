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
    let sb = common::realize_sb_result(fs, root, 0xE471_F1A8, String::from("ext4"))?;
    Ok((m, sb))
}

#[test]
fn truncate_free_failure_preserves_quota_and_tree() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/truncate-free-fail-tree.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    m.state().mount.write_at(ino, 0, &vec![0xA9; (bs * 5) as usize]).expect("seed file data");
    sb.sync_fs(true).expect("checkpoint valid baseline");
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_free = m.state().mount.state_free_blocks();
    let before_map = m.state().mount.extent_map(ino).expect("extent map before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    let baseline = recovery::snapshot(&disk);
    recovery::check_media(&baseline, ino);

    m.state().mount.fail_next_free_block_for_tests();
    let err = m.state().mount.truncate_inode(ino, bs).expect_err("injected block-free failure");

    assert_eq!(err, ext4::MountError::BlockIo);
    assert_eq!(m.state().mount.free_block_failure_count_for_tests(), 1);
    let recovered = recovery::assert_recovered_durable_baseline(&disk, &baseline,
        qid, ino, before_free, &before_raw, before_q.dqb_curspace);
    assert_eq!(recovered.fs.state().mount.extent_map(ino).unwrap(), before_map);
}

#[test]
fn conversion_zeroes_only_requested_blocks_at_metadata_quota_limit() {
    common::boot_hosted_pmm();
    let (fs, sb) = mount_result(seeded_quota_disk()).unwrap();
    let mount = &fs.state().mount;
    let ino = fs.state().create_at(b"/quota-split", 0o644).unwrap().ino() as u32;
    let bs = u64::from(mount.sb.block_size);
    for (start, len) in [(0,1), (2,1), (4,1), (10,3)] {
        mount.write_at(ino, start * bs, &vec![b'X'; (len * bs) as usize]).unwrap();
    }
    let before = mount.extent_map(ino).unwrap();
    assert_eq!(before.len(), 4);
    let qid = Kqid::project(0);
    let quota = vfs::quota_getquota(&sb, qid).unwrap();
    vfs::quota_setquota(&sb, qid, vfs::MemDqblk {
        dqb_bhardlimit: quota.dqb_curspace, dqb_curspace: quota.dqb_curspace,
        dqb_curinodes: quota.dqb_curinodes, ..vfs::MemDqblk::new()
    }).unwrap();
    vfs::quota_enable_limits(&sb, vfs::QuotaType::Project).unwrap();
    // A new allocation is refused, whereas an in-place conversion still fits.
    assert_eq!(mount.write_at(ino, 23 * bs, &[0x63]), Err(ext4::MountError::Quota(vfs::VfsError::Edquot)));
    let free = mount.state_free_blocks();
    mount.zero_range_inode(ino, 11 * bs, bs, true, false).unwrap();
    assert_eq!(mount.extent_map(ino).unwrap(), before);
    assert_eq!(mount.state_free_blocks(), free);
    assert_eq!(vfs::quota_getquota(&sb, qid).unwrap().dqb_curspace, quota.dqb_curspace);
    let raw = mount.read_inode(ino).unwrap();
    for lb in [0, 2, 4, 10, 11, 12] {
        let bytes = mount.read_file_block(&raw, lb).unwrap();
        assert!(bytes.iter().all(|&b| b == if lb == 11 { 0 } else { b'X' }), "block {lb}");
    }
}
