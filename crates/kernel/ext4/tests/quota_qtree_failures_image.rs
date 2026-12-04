extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;

use block::BlockDevice;
use vfs::fs::FileSystem;
use vfs::{Kqid, MemDqblk, SuperBlock};

#[path = "quota_cleanup_failures_image/recovery.rs"]
mod recovery;

const EMPTY_QTREE_INSERT_QBLK_WRITES: u32 = 9;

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

fn checkpoint(m: &ext4::rootfs::Ext4Mount, sb: &SuperBlock,
    disk: &Arc<dyn BlockDevice>) -> (Vec<u8>, u32) {
    sb.sync_fs(true).expect("checkpoint pre-fault quota tree");
    (recovery::snapshot(disk), m.state().mount.sb.prj_quota_inum)
}

#[test]
fn qtree_insert_qinfo_failure_removes_new_quota_record() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(42);
    let (baseline, quota_ino) = checkpoint(&m, &sb, &disk);
    m.state().mount.fail_next_quota_info_write_for_tests();
    assert_eq!(
        vfs::quota_setquota(&sb, qid, MemDqblk { dqb_curspace: 1024, ..MemDqblk::new() }),
        Err(vfs::VfsError::Eio),
    );
    let recovered = recovery::assert_recovered_tree_matches(&disk, &baseline, Kqid::project(1), quota_ino);
    assert_eq!(vfs::quota_getnextquota(&recovered.sb, Kqid::project(1)), Err(vfs::VfsError::Enoent));
    drop(sb); drop(m);

    let (_m2, sb2) = mount_result(disk).expect("remount after failed insert");
    assert_eq!(vfs::quota_getnextquota(&sb2, Kqid::project(1)), Err(vfs::VfsError::Enoent));
    assert_eq!(vfs::quota_getquota(&sb2, qid).expect("absent quota shell").dqb_curspace, 0);
}

#[test]
fn qtree_insert_record_failure_removes_new_quota_record() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(43);
    let (baseline, quota_ino) = checkpoint(&m, &sb, &disk);
    m.state().mount.fail_next_quota_record_write_for_tests();
    assert_eq!(
        vfs::quota_setquota(&sb, qid, MemDqblk { dqb_curspace: 2048, ..MemDqblk::new() }),
        Err(vfs::VfsError::Eio),
    );
    let recovered = recovery::assert_recovered_tree_matches(&disk, &baseline, Kqid::project(1), quota_ino);
    assert_eq!(vfs::quota_getnextquota(&recovered.sb, Kqid::project(1)), Err(vfs::VfsError::Enoent));
    drop(sb); drop(m);

    let (_m2, sb2) = mount_result(disk.clone()).expect("remount after failed record write");
    assert_eq!(vfs::quota_getnextquota(&sb2, Kqid::project(1)), Err(vfs::VfsError::Enoent));
    assert_eq!(vfs::quota_getquota(&sb2, qid).expect("absent quota shell").dqb_curspace, 0);
    drop(sb2); drop(_m2);

    let (_m3, sb3) = mount_result(disk).expect("remount for successful retry");
    vfs::quota_setquota(&sb3, qid, MemDqblk { dqb_curspace: 4096, ..MemDqblk::new() }).expect("retry quota set");
    vfs::quota_sync(&sb3, vfs::QuotaType::Project).expect("retry quota sync");
    assert_eq!(vfs::quota_getnextquota(&sb3, Kqid::project(1)).expect("retry record reachable").0, qid);
    assert_eq!(vfs::quota_getquota(&sb3, qid).expect("retry record").dqb_curspace, 4096);
}

#[test]
fn qtree_insert_record_failure_cleanup_qblk_failure_is_retryable() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(44);
    let (baseline, quota_ino) = checkpoint(&m, &sb, &disk);
    m.state().mount.fail_next_quota_record_write_for_tests();
    m.state().mount.fail_quota_qblk_write_after_for_tests(EMPTY_QTREE_INSERT_QBLK_WRITES);
    assert_eq!(
        vfs::quota_setquota(&sb, qid, MemDqblk { dqb_curspace: 8192, ..MemDqblk::new() }),
        Err(vfs::VfsError::Eio),
    );
    let recovered = recovery::assert_recovered_tree_matches(&disk, &baseline, Kqid::project(1), quota_ino);
    assert_eq!(vfs::quota_getnextquota(&recovered.sb, Kqid::project(1)), Err(vfs::VfsError::Enoent));
    drop(sb); drop(m);

    let (_m2, sb2) = mount_result(disk.clone()).expect("remount after failed cleanup");
    assert_eq!(vfs::quota_getnextquota(&sb2, Kqid::project(1)), Err(vfs::VfsError::Enoent));
    assert_eq!(vfs::quota_getquota(&sb2, qid).expect("empty leaf quota shell").dqb_curspace, 0);
    drop(sb2); drop(_m2);

    let (_m3, sb3) = mount_result(disk).expect("remount for retry after failed cleanup");
    vfs::quota_setquota(&sb3, qid, MemDqblk { dqb_curspace: 16 * 1024, ..MemDqblk::new() }).expect("retry quota set");
    vfs::quota_sync(&sb3, vfs::QuotaType::Project).expect("retry quota sync");
    assert_eq!(vfs::quota_getnextquota(&sb3, Kqid::project(1)).expect("retry record reachable").0, qid);
    assert_eq!(vfs::quota_getquota(&sb3, qid).expect("retry record").dqb_curspace, 16 * 1024);
}

#[test]
fn qtree_release_qinfo_failure_keeps_quota_off_retryable() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(45);
    vfs::quota_setquota(&sb, qid, MemDqblk { dqb_curspace: 4096, ..MemDqblk::new() }).expect("seed quota record");
    vfs::quota_sync(&sb, vfs::QuotaType::Project).expect("sync seeded record");
    vfs::quota_setquota(&sb, qid, MemDqblk::new()).expect("make quota record fake");
    let (baseline, quota_ino) = checkpoint(&m, &sb, &disk);
    m.state().mount.fail_quota_info_write_after_for_tests(1);
    assert_eq!(vfs::quota_off(&sb, vfs::QuotaType::Project), Err(vfs::VfsError::Eio));
    assert!(sb.s_dquot.is_closing(vfs::QuotaType::Project), "failed release keeps quota-off retryable");
    let recovered = recovery::assert_recovered_tree_matches(&disk, &baseline, qid, quota_ino);
    assert_eq!(vfs::quota_getnextquota(&recovered.sb, qid).expect("recovered record").0, qid);

    vfs::quota_off(&sb, vfs::QuotaType::Project).expect("retry quota_off after release qinfo failure");
    common::unmount(&sb);
    drop(sb); drop(m);

    let (_m2, sb2) = mount_result(disk).expect("remount after release retry");
    assert_eq!(vfs::quota_getnextquota(&sb2, Kqid::project(1)), Err(vfs::VfsError::Enoent));
    assert_eq!(vfs::quota_getquota(&sb2, qid).expect("released quota shell").dqb_curspace, 0);
}

#[test]
fn qtree_release_qinfo_failure_rollback_record_failure_keeps_quota_off_retryable() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw mount with hidden quota");
    let qid = Kqid::project(46);
    vfs::quota_setquota(&sb, qid, MemDqblk { dqb_curspace: 4096, ..MemDqblk::new() }).expect("seed quota record");
    vfs::quota_sync(&sb, vfs::QuotaType::Project).expect("sync seeded record");
    vfs::quota_setquota(&sb, qid, MemDqblk::new()).expect("make quota record fake");
    let (baseline, quota_ino) = checkpoint(&m, &sb, &disk);
    m.state().mount.fail_quota_info_write_after_for_tests(1);
    m.state().mount.fail_next_quota_record_write_for_tests();
    assert_eq!(vfs::quota_off(&sb, vfs::QuotaType::Project), Err(vfs::VfsError::Eio));
    assert!(sb.s_dquot.is_closing(vfs::QuotaType::Project), "failed release rollback keeps quota-off retryable");
    let recovered = recovery::assert_recovered_tree_matches(&disk, &baseline, qid, quota_ino);
    assert_eq!(vfs::quota_getnextquota(&recovered.sb, qid).expect("recovered record").0, qid);

    vfs::quota_off(&sb, vfs::QuotaType::Project).expect("retry quota_off after failed release rollback");
    common::unmount(&sb);
    drop(sb); drop(m);

    let (_m2, sb2) = mount_result(disk).expect("remount after release rollback retry");
    assert_eq!(vfs::quota_getnextquota(&sb2, Kqid::project(1)), Err(vfs::VfsError::Enoent));
    assert_eq!(vfs::quota_getquota(&sb2, qid).expect("released quota shell").dqb_curspace, 0);
}

#[test]
fn acquired_dquot_updates_do_not_provision_a_qtree_record() {
    common::boot_hosted_pmm();
    let (m, sb) = mount_result(seeded_quota_disk()).expect("rw quota mount");
    let qid = Kqid::project(71);
    let dq = sb.s_dquot.dqget(qid).expect("acquire provisions record");
    assert_eq!(vfs::quota_getnextquota(&sb, Kqid::project(71)).expect("record visible").0, qid);
    m.state().mount.fail_quota_qblk_write_after_for_tests(1);
    vfs::quota_setquota(&sb, qid, MemDqblk { dqb_curspace: 4096, ..MemDqblk::new() })
        .expect("established update only writes record");
    assert_eq!(sb.s_dquot.dqget(Kqid::project(0x01020304)).err(), Some(vfs::VfsError::Eio),
        "qtree fault remains armed until a new acquisition");
    sb.s_dquot.dqput(dq);
}

#[test]
fn failed_acquisition_does_not_activate_and_retry_provisions_record() {
    common::boot_hosted_pmm();
    let (m, sb) = mount_result(seeded_quota_disk()).expect("rw quota mount");
    let qid = Kqid::project(72);
    m.state().mount.fail_next_quota_record_write_for_tests();
    assert_eq!(sb.s_dquot.dqget(qid).err(), Some(vfs::VfsError::Eio));
    assert_eq!(vfs::quota_getnextquota(&sb, qid), Err(vfs::VfsError::Enoent));
    let dq = sb.s_dquot.dqget(qid).expect("retry acquisition");
    assert_eq!(vfs::quota_getnextquota(&sb, qid).expect("retry record").0, qid);
    sb.s_dquot.dqput(dq);
}

#[test]
fn concurrent_acquisitions_share_one_record_and_preserve_distinct_records() {
    common::boot_hosted_pmm();
    let disk = seeded_quota_disk();
    let (m, sb) = mount_result(disk.clone()).expect("rw quota mount");
    m.state().mount.begin_batch();
    let ids = [0x01020301, 0x01020301, 0x01020301, 0x01020301,
        0x01020302, 0x01020303, 0x01020304, 0x01020305];
    let start = std::sync::Barrier::new(ids.len());
    let refs = std::thread::scope(|scope| {
        let joins: Vec<_> = ids.into_iter().map(|id| {
            let sb = &sb;
            let start = &start;
            scope.spawn(move || {
                start.wait();
                sb.s_dquot.dqget(Kqid::project(id)).expect("concurrent acquisition")
            })
        }).collect();
        joins.into_iter().map(|join| join.join().expect("acquisition thread")).collect::<Vec<_>>()
    });
    for dq in &refs[..4] { assert!(Arc::ptr_eq(&refs[0], dq), "same canonical dquot"); }
    let unique = &ids[3..];
    let mut next = unique[0];
    for &id in unique {
        let (found, _) = vfs::quota_getnextquota(&sb, Kqid::project(next)).expect("next unique record");
        assert_eq!(found, Kqid::project(id));
        vfs::quota_setquota(&sb, found, MemDqblk { dqb_curspace: u64::from(id), ..MemDqblk::new() })
            .expect("persist independent usage");
        next = id + 1;
    }
    assert_eq!(vfs::quota_getnextquota(&sb, Kqid::project(next)), Err(vfs::VfsError::Enoent));
    for dq in refs { sb.s_dquot.dqput(dq); }
    m.state().mount.commit_batch().expect("persist acquisitions");
    drop(sb); drop(m);
    let (_reopened, sb) = mount_result(disk).expect("independent reopen");
    for &id in unique {
        assert_eq!(vfs::quota_getquota(&sb, Kqid::project(id)).expect("reopened usage").dqb_curspace,
            u64::from(id));
    }
}
