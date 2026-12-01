extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;

use block::BlockDevice;
use vfs::fs::FileSystem;
use vfs::{Kqid, SuperBlock, VfsError};

#[path = "quota_cleanup_failures_image/recovery.rs"]
mod recovery;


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

fn assert_quota_rollback_dirty_error(err: ext4::MountError) {
    assert!(matches!(err, ext4::MountError::Quota(VfsError::Eio)));
}

#[test]
fn inline_append_inode_failure_quota_rollback_dirty_failure_surfaces_quota_error() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/inline-rollback-dirty-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as usize;

    let before_free = m.state().mount.state_free_blocks();
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    sb.sync_fs(true).expect("checkpoint inline pre-fault state");
    let baseline = recovery::snapshot(&disk);

    m.state().mount.fail_next_inode_write_for_tests();
    m.state().mount.fail_quota_mark_dirty_after_for_tests(1);
    let err = m.state().mount.append_block(ino, &vec![0x51; bs]).expect_err("rollback quota dirty fails");

    assert_quota_rollback_dirty_error(err);
    assert_eq!(m.state().mount.state_free_blocks(), before_free);
    let after_raw = m.state().mount.read_inode(ino).expect("raw after");
    assert_eq!(after_raw.i_blocks, before_raw.i_blocks);
    assert_eq!(after_raw.size, before_raw.size);
    let after_q = vfs::quota_getquota(&sb, qid).expect("quota after");
    assert_eq!(after_q.dqb_curspace, before_q.dqb_curspace + bs as u64);
    recovery::assert_recovered_durable_baseline(&disk, &baseline, qid, ino,
        before_free, &before_raw, before_q.dqb_curspace);
}

#[test]
fn external_insert_inode_failure_quota_rollback_dirty_failure_preserves_tree() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/external-rollback-dirty-fail.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    for lb in [0u64, 2, 4, 6, 8] {
        m.state().mount.write_at(ino, lb * bs, &[0x61]).expect("seed external tree");
    }
    let before_free = m.state().mount.state_free_blocks();
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_map = m.state().mount.extent_map(ino).expect("extent map before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    assert_eq!(ext4::parse_extent_header(&before_raw.i_block).expect("extent header").depth, 1);
    sb.sync_fs(true).expect("checkpoint external pre-fault state");
    let baseline = recovery::snapshot(&disk);

    m.state().mount.fail_next_inode_write_for_tests();
    m.state().mount.fail_quota_mark_dirty_after_for_tests(1);
    let err = m.state().mount.append_block(ino, &vec![0x62; bs as usize]).expect_err("rollback quota dirty fails");

    assert_quota_rollback_dirty_error(err);
    assert_eq!(m.state().mount.state_free_blocks(), before_free);
    let after_raw = m.state().mount.read_inode(ino).expect("raw after");
    assert_eq!(after_raw.i_blocks, before_raw.i_blocks);
    assert_eq!(after_raw.size, before_raw.size);
    assert_eq!(m.state().mount.extent_map(ino).expect("extent map after"), before_map);
    let after_q = vfs::quota_getquota(&sb, qid).expect("quota after");
    assert_eq!(after_q.dqb_curspace, before_q.dqb_curspace + bs);
    recovery::assert_recovered_durable_baseline(&disk, &baseline, qid, ino,
        before_free, &before_raw, before_q.dqb_curspace);
}
