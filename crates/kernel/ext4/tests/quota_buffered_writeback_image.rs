extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;

use block::BlockDevice;
use vfs::fs::FileSystem;
use vfs::{Kqid, MemDqblk, SuperBlock};


fn seeded_quota_disk() -> Arc<dyn BlockDevice> {
    common::project_quota::disk()
}

fn mount_result(disk: Arc<dyn BlockDevice>) -> vfs::KResult<(Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>)> {
    let m = ext4::rootfs::Ext4Mount::open(disk).expect("Ext4Mount::open");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb_result(fs, root, 0xE471_B6F0, String::from("ext4"))?;
    Ok((m, sb))
}

fn check_disk(sb: &SuperBlock, disk: &Arc<dyn BlockDevice>, label: &str) {
    sb.sync_fs(true).expect("checkpoint writeback image");
    common::project_quota::check_image(&common::project_quota::snapshot(disk), label);
}

fn quota_space_matches_i_blocks(m: &ext4::rootfs::Ext4Mount, sb: &SuperBlock,
    ino: u32, qid: Kqid, baseline: u64) -> u64 {
    let raw = m.state().mount.read_inode(ino).expect("read raw inode");
    let q = vfs::quota_getquota(sb, qid).expect("quota record");
    assert_eq!(q.dqb_curspace, baseline + raw.i_blocks as u64 * 512);
    q.dqb_curspace
}

#[test]
fn buffered_writeback_charges_project_quota_on_success() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let baseline = vfs::quota_getquota(&sb, qid).expect("quota baseline").dqb_curspace;
    let inode = m.state().create_at(b"/buffered-writeback-success.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as usize;
    let file = m.state().wrap_file(ino).expect("wrap file");

    assert_eq!(file.write(0, &vec![0x41; bs]).expect("buffered write"), bs);
    file.i_mapping().expect("mapping").writeback().expect("writeback");

    let raw = m.state().mount.read_inode(ino).expect("raw after writeback");
    assert_eq!(raw.size, bs as u64);
    assert_eq!(quota_space_matches_i_blocks(&m, &sb, ino, qid, baseline),
        baseline + raw.i_blocks as u64 * 512);
    check_disk(&sb, &disk, "buffered-writeback-success");
}

#[test]
fn buffered_write_edquot_leaves_disk_and_quota_unchanged() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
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
    assert_eq!(file.write(0, &vec![0x42; bs]), Err(vfs::VfsError::Edquot));
    assert_eq!(file.i_mapping().expect("mapping").writeback(), Ok(()));

    let after_raw = m.state().mount.read_inode(ino).expect("raw after");
    assert_eq!(m.state().mount.state_free_blocks(), before_free);
    assert_eq!(after_raw.i_blocks, before_raw.i_blocks);
    assert_eq!(after_raw.size, before_raw.size);
    assert_eq!(vfs::quota_getquota(&sb, qid).expect("quota after").dqb_curspace, before_q.dqb_curspace);
    check_disk(&sb, &disk, "buffered-write-edquot");
}

#[test]
fn buffered_writeback_data_failure_rolls_project_quota_back_and_redirties() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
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
    assert!(quota_space_matches_i_blocks(&m, &sb, ino, qid, before_q.dqb_curspace)
        > before_q.dqb_curspace);
    check_disk(&sb, &disk, "buffered-writeback-data-retry");
}

#[test]
fn buffered_writeback_quota_rollback_dirty_failure_preserves_quota_for_retry() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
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
    assert_eq!(quota_space_matches_i_blocks(&m, &sb, ino, qid, before_q.dqb_curspace),
        before_q.dqb_curspace + bs as u64);
    check_disk(&sb, &disk, "buffered-writeback-quota-retry");
}

#[test]
fn delayed_block_quota_moves_between_reserved_and_used_on_writeback() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).unwrap();
    let qid = Kqid::project(0);
    let file = m.state().create_at(b"/reserved", 0o600).unwrap();
    let other = m.state().create_at(b"/competing", 0o600).unwrap();
    let bs = u64::from(m.state().mount.sb.block_size);
    let quota = || vfs::quota_getquota(&sb, qid).unwrap();
    let before = quota();
    let used = before.dqb_curspace;
    let reserved = before.dqb_rsvspace;
    vfs::quota_setquota(&sb, qid, MemDqblk { dqb_bhardlimit: used + reserved + bs, ..before }).unwrap();
    vfs::quota_enable_limits(&sb, vfs::QuotaType::Project).unwrap();
    let check = |used, reserved| {
        let q = quota();
        assert_eq!((q.dqb_curspace, q.dqb_rsvspace), (used, reserved));
    };
    assert_eq!(file.write(0, &[1]), Ok(1));
    assert_eq!(file.write(2, &[2]), Ok(1));
    check(used, reserved + bs);
    assert_eq!(other.write(0, &[3]), Err(vfs::VfsError::Edquot));
    file.truncate(0).unwrap();
    check(used, reserved);
    assert_eq!(other.write(0, &[4]), Ok(1));
    m.state().mount.fail_next_data_write_for_tests();
    let mapping = other.i_mapping().unwrap();
    assert_eq!(mapping.writeback(), Err(()));
    check(used, reserved + bs);
    mapping.writeback().unwrap();
    check(used + bs, reserved);
    assert_eq!(other.write(0, &[5]), Ok(1));
    check(used + bs, reserved);
    assert_eq!(other.write(bs, &[6]), Err(vfs::VfsError::Edquot));
    check_disk(&sb, &disk, "delayed-quota-reservation");
}

#[test]
fn project_id_change_transfers_delayed_bytes_with_the_inode() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).unwrap();
    let file = m.state().create_at(b"/transfer-pending", 0o600).unwrap();
    let bs = u64::from(m.state().mount.sb.block_size);
    let quota = |id| vfs::quota_getquota(&sb, Kqid::project(id)).unwrap();
    let initial = quota(0);
    let inherited = quota(77);
    file.write(0, &[0x41]).unwrap();
    let mut attr = file.fileattr_get().unwrap();
    attr.fsx_projid = 77;
    file.fileattr_set(&attr).unwrap();
    assert_eq!(quota(0).dqb_rsvspace, initial.dqb_rsvspace);
    assert_eq!(quota(77).dqb_rsvspace, inherited.dqb_rsvspace + bs);
    file.i_mapping().unwrap().writeback().unwrap();
    assert_eq!(quota(77).dqb_rsvspace, inherited.dqb_rsvspace);
    assert_eq!(quota(77).dqb_curspace, inherited.dqb_curspace + bs);
    check_disk(&sb, &disk, "delayed-quota-project-transfer");
}

#[test]
fn final_orphan_eviction_releases_delayed_quota_and_bitmap_claims() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).unwrap();
    let qid = Kqid::project(0);
    let quota = || vfs::quota_getquota(&sb, qid).unwrap();
    let file = m.state().create_anonymous_at(b"/", 0o600).unwrap();
    let initial = quota();
    let stat = sb.statfs().unwrap();
    let free = stat.f_bfree;
    let ino = file.ino() as u32;
    file.write(0, &[0xc8]).unwrap();
    assert_eq!(quota().dqb_rsvspace, initial.dqb_rsvspace + u64::from(m.state().mount.sb.block_size));
    drop(file);
    // The counted inode's final put owns eviction; do not delete it twice.
    let mount = &m.state().mount;
    let index = (ino - 1) % mount.sb.inodes_per_group;
    let group = mount.group_desc((ino - 1) / mount.sb.inodes_per_group).unwrap();
    let bitmap = mount.read_meta_byte_range(group.inode_bitmap * u64::from(mount.sb.block_size),
        mount.sb.block_size as usize).unwrap();
    assert_eq!(bitmap[index as usize / 8] & (1 << (index % 8)), 0);
    assert_eq!(sb.statfs().unwrap().f_ffree, stat.f_ffree + 1);
    assert_eq!(quota().dqb_curinodes + 1, initial.dqb_curinodes);
    assert_eq!(quota().dqb_rsvspace, initial.dqb_rsvspace);
    assert_eq!(sb.statfs().unwrap().f_bfree, free);
    check_disk(&sb, &disk, "delayed-quota-orphan-eviction");
}

#[test]
fn disabling_project_limits_keeps_dirty_block_accounting() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).unwrap();
    let kind = vfs::QuotaType::Project;
    vfs::quota_enable_limits(&sb, kind).unwrap();
    vfs::quota_disable_limits(&sb, kind).unwrap();
    let qid = Kqid::project(0);
    let before = vfs::quota_getquota(&sb, qid).unwrap();
    let file = m.state().create_at(b"/limits-off-writeback", 0o600).unwrap();
    let bs = u64::from(m.state().mount.sb.block_size);
    file.write(0, &[0x42]).unwrap();
    let pending = vfs::quota_getquota(&sb, qid).unwrap();
    assert_eq!(pending.dqb_rsvspace, before.dqb_rsvspace + bs);
    file.i_mapping().unwrap().writeback().unwrap();
    let settled = vfs::quota_getquota(&sb, qid).unwrap();
    assert_eq!(settled.dqb_rsvspace, before.dqb_rsvspace);
    assert_eq!(settled.dqb_curspace, pending.dqb_curspace + bs);
    check_disk(&sb, &disk, "limits-off-writeback");
}

#[test]
fn partial_writeback_charges_only_submitted_ranges_until_retry() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (fs, sb) = mount_result(disk.clone()).unwrap();
    let m = &fs.state().mount;
    let file = fs.state().create_at(b"/partial-quota", 0o600).unwrap();
    let quota = || {
        let record = vfs::quota_getquota(&sb, Kqid::project(0)).unwrap();
        (record.dqb_curspace, record.dqb_rsvspace)
    };
    let (used, reserved) = quota();
    let bytes = u64::from(m.sb.block_size);
    file.write(0, &[0x77]).unwrap();
    file.write(2 * bytes, &[0x44]).unwrap();
    let mapping = file.i_mapping().unwrap();
    m.begin_batch();
    m.fail_data_write_after_for_tests(1);
    assert_eq!(mapping.writeback(), Err(()));
    assert_eq!(quota(), (used + bytes, reserved + bytes));
    mapping.writeback().unwrap();
    assert_eq!(quota(), (used + 2 * bytes, reserved));
    let raw = m.read_inode(file.ino() as u32).unwrap();
    assert_eq!(m.read_file_block(&raw, 0).unwrap()[0], 0x77);
    assert_eq!(m.read_file_block(&raw, 2).unwrap()[0], 0x44);
    m.commit_batch().expect("commit partial writeback batch");
    check_disk(&sb, &disk, "partial-writeback-retry");
}
