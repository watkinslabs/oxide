extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;

use block::BlockDevice;
use vfs::fs::FileSystem;
use vfs::inode::FS_PROJINHERIT_FL;
use vfs::{CreateCtx, FileAttr, Kqid, SuperBlock, VfsError};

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

fn set_project_dir(m: &Arc<ext4::rootfs::Ext4Mount>, path: &[u8], projid: u32) {
    m.state().mkdir_at(path, 0o755).expect("mkdir project dir");
    let dir = m.state().lookup_inode_any(path).expect("lookup project dir");
    let flags = dir.fileattr_get().expect("project dir attrs").flags;
    dir.fileattr_set(&FileAttr { flags: flags | FS_PROJINHERIT_FL, fsx_projid: projid, ..Default::default() })
        .expect("set project inherit");
}

fn quota(sb: &SuperBlock, qid: Kqid) -> vfs::MemDqblk {
    vfs::quota_getquota(sb, qid).expect("quota record")
}

fn assert_direct_rollback(m: &Arc<ext4::rootfs::Ext4Mount>, sb: &SuperBlock, qid: Kqid, path: &[u8], before: vfs::MemDqblk, free_inodes: u32) {
    assert!(m.state().lookup_inode_any(path).is_none(), "failed create must not leave namespace entry");
    assert_eq!(m.state().mount.state_free_inodes(), free_inodes, "failed create must return the inode");
    let after = quota(sb, qid);
    assert_eq!(after.dqb_curinodes, before.dqb_curinodes, "failed create must release inode quota");
    assert_eq!(after.dqb_curspace, before.dqb_curspace, "failed create must not change block quota");
}

fn assert_iop_rollback(dir: &vfs::InodeRef, name: &str, m: &Arc<ext4::rootfs::Ext4Mount>, sb: &SuperBlock, qid: Kqid, before: vfs::MemDqblk, free_inodes: u32) {
    assert!(dir.lookup(name).is_err(), "failed i_op create must not leave namespace entry");
    assert_eq!(m.state().mount.state_free_inodes(), free_inodes, "failed i_op create must return the inode");
    let after = quota(sb, qid);
    assert_eq!(after.dqb_curinodes, before.dqb_curinodes, "failed i_op create must release inode quota");
    assert_eq!(after.dqb_curspace, before.dqb_curspace, "failed i_op create must not change block quota");
}

#[test]
fn create_family_inode_write_failure_releases_project_quota_charge() {
    common::boot_hosted_pmm();
    let (m, sb) = mount_result(seeded_quota_disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(123);
    set_project_dir(&m, b"/proj", 123);
    let base = quota(&sb, qid);
    assert_eq!(base.dqb_curinodes, 1);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_next_inode_write_for_tests();
    assert!(m.state().create_at(b"/proj/file", 0o644).is_none(), "create must fail at inode write");
    assert_direct_rollback(&m, &sb, qid, b"/proj/file", base, free);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_next_inode_write_for_tests();
    assert_eq!(m.state().mkdir_at(b"/proj/dir", 0o755), Err(VfsError::Eio));
    assert_direct_rollback(&m, &sb, qid, b"/proj/dir", base, free);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_next_inode_write_for_tests();
    assert_eq!(m.state().symlink_at(b"file", b"/proj/link"), Err(VfsError::Eio));
    assert_direct_rollback(&m, &sb, qid, b"/proj/link", base, free);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_next_inode_write_for_tests();
    assert_eq!(m.state().mknod_at(b"/proj/fifo", (vfs::S_IFIFO as u16) | 0o600, 0), Err(VfsError::Eio));
    assert_direct_rollback(&m, &sb, qid, b"/proj/fifo", base, free);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_next_inode_write_for_tests();
    assert!(m.state().create_anonymous_at(b"/proj", 0o600).is_none(), "tmpfile must fail at inode write");
    assert_eq!(m.state().mount.state_free_inodes(), free, "failed tmpfile must return the inode");
    assert_eq!(quota(&sb, qid).dqb_curinodes, base.dqb_curinodes, "failed tmpfile must release inode quota");
}

#[test]
fn vfs_create_family_inode_write_failure_releases_project_quota_charge() {
    common::boot_hosted_pmm();
    let (m, sb) = mount_result(seeded_quota_disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(123);
    set_project_dir(&m, b"/iop-proj", 123);
    let dir = m.state().lookup_inode_any(b"/iop-proj").expect("lookup project dir");
    let base = quota(&sb, qid);
    assert_eq!(base.dqb_curinodes, 1);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_next_inode_write_for_tests();
    match dir.create_child("file", 0o644, &CreateCtx::root()) {
        Err(e) => assert_eq!(e, VfsError::Eio),
        Ok(_) => panic!("create unexpectedly succeeded"),
    }
    assert_iop_rollback(&dir, "file", &m, &sb, qid, base, free);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_next_inode_write_for_tests();
    match dir.mkdir("dir", 0o755, &CreateCtx::root()) {
        Err(e) => assert_eq!(e, VfsError::Eio),
        Ok(_) => panic!("mkdir unexpectedly succeeded"),
    }
    assert_iop_rollback(&dir, "dir", &m, &sb, qid, base, free);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_next_inode_write_for_tests();
    assert_eq!(dir.symlink_child("link", b"file", &CreateCtx::root()), Err(VfsError::Eio));
    assert_iop_rollback(&dir, "link", &m, &sb, qid, base, free);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_next_inode_write_for_tests();
    assert_eq!(dir.mknod_child("fifo", (vfs::S_IFIFO as u16) | 0o600, 0, &CreateCtx::root()), Err(VfsError::Eio));
    assert_iop_rollback(&dir, "fifo", &m, &sb, qid, base, free);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_next_inode_write_for_tests();
    match dir.tmpfile(0o600, &CreateCtx::root()) {
        Err(e) => assert_eq!(e, VfsError::Eio),
        Ok(_) => panic!("tmpfile unexpectedly succeeded"),
    }
    assert_eq!(m.state().mount.state_free_inodes(), free, "failed i_op tmpfile must return the inode");
    let after = quota(&sb, qid);
    assert_eq!(after.dqb_curinodes, base.dqb_curinodes, "failed i_op tmpfile must release inode quota");
    assert_eq!(after.dqb_curspace, base.dqb_curspace, "failed i_op tmpfile must not change block quota");
}

#[test]
fn create_family_inode_write_and_cleanup_dirty_failure_releases_project_quota_charge() {
    common::boot_hosted_pmm();
    let (m, sb) = mount_result(seeded_quota_disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(123);
    set_project_dir(&m, b"/dirty-proj", 123);
    let base = quota(&sb, qid);
    assert_eq!(base.dqb_curinodes, 1);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_quota_mark_dirty_after_for_tests(1);
    m.state().mount.fail_next_inode_write_for_tests();
    assert!(m.state().create_at(b"/dirty-proj/file", 0o644).is_none(), "create must fail at inode write");
    assert_direct_rollback(&m, &sb, qid, b"/dirty-proj/file", base, free);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_quota_mark_dirty_after_for_tests(1);
    m.state().mount.fail_next_inode_write_for_tests();
    assert_eq!(m.state().mkdir_at(b"/dirty-proj/dir", 0o755), Err(VfsError::Eio));
    assert_direct_rollback(&m, &sb, qid, b"/dirty-proj/dir", base, free);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_quota_mark_dirty_after_for_tests(1);
    m.state().mount.fail_next_inode_write_for_tests();
    assert_eq!(m.state().symlink_at(b"file", b"/dirty-proj/link"), Err(VfsError::Eio));
    assert_direct_rollback(&m, &sb, qid, b"/dirty-proj/link", base, free);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_quota_mark_dirty_after_for_tests(1);
    m.state().mount.fail_next_inode_write_for_tests();
    assert_eq!(m.state().mknod_at(b"/dirty-proj/fifo", (vfs::S_IFIFO as u16) | 0o600, 0), Err(VfsError::Eio));
    assert_direct_rollback(&m, &sb, qid, b"/dirty-proj/fifo", base, free);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_quota_mark_dirty_after_for_tests(1);
    m.state().mount.fail_next_inode_write_for_tests();
    assert!(m.state().create_anonymous_at(b"/dirty-proj", 0o600).is_none(), "tmpfile must fail at inode write");
    assert_eq!(m.state().mount.state_free_inodes(), free, "failed tmpfile must return the inode");
    let after = quota(&sb, qid);
    assert_eq!(after.dqb_curinodes, base.dqb_curinodes, "failed tmpfile must release inode quota");
    assert_eq!(after.dqb_curspace, base.dqb_curspace, "failed tmpfile must not change block quota");
}

#[test]
fn vfs_create_family_inode_write_and_cleanup_dirty_failure_releases_project_quota_charge() {
    common::boot_hosted_pmm();
    let (m, sb) = mount_result(seeded_quota_disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(123);
    set_project_dir(&m, b"/iop-dirty-proj", 123);
    let dir = m.state().lookup_inode_any(b"/iop-dirty-proj").expect("lookup project dir");
    let base = quota(&sb, qid);
    assert_eq!(base.dqb_curinodes, 1);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_quota_mark_dirty_after_for_tests(1);
    m.state().mount.fail_next_inode_write_for_tests();
    match dir.create_child("file", 0o644, &CreateCtx::root()) {
        Err(e) => assert_eq!(e, VfsError::Eio),
        Ok(_) => panic!("create unexpectedly succeeded"),
    }
    assert_iop_rollback(&dir, "file", &m, &sb, qid, base, free);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_quota_mark_dirty_after_for_tests(1);
    m.state().mount.fail_next_inode_write_for_tests();
    match dir.mkdir("dir", 0o755, &CreateCtx::root()) {
        Err(e) => assert_eq!(e, VfsError::Eio),
        Ok(_) => panic!("mkdir unexpectedly succeeded"),
    }
    assert_iop_rollback(&dir, "dir", &m, &sb, qid, base, free);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_quota_mark_dirty_after_for_tests(1);
    m.state().mount.fail_next_inode_write_for_tests();
    assert_eq!(dir.symlink_child("link", b"file", &CreateCtx::root()), Err(VfsError::Eio));
    assert_iop_rollback(&dir, "link", &m, &sb, qid, base, free);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_quota_mark_dirty_after_for_tests(1);
    m.state().mount.fail_next_inode_write_for_tests();
    assert_eq!(dir.mknod_child("fifo", (vfs::S_IFIFO as u16) | 0o600, 0, &CreateCtx::root()), Err(VfsError::Eio));
    assert_iop_rollback(&dir, "fifo", &m, &sb, qid, base, free);

    let free = m.state().mount.state_free_inodes();
    m.state().mount.fail_quota_mark_dirty_after_for_tests(1);
    m.state().mount.fail_next_inode_write_for_tests();
    match dir.tmpfile(0o600, &CreateCtx::root()) {
        Err(e) => assert_eq!(e, VfsError::Eio),
        Ok(_) => panic!("tmpfile unexpectedly succeeded"),
    }
    assert_eq!(m.state().mount.state_free_inodes(), free, "failed i_op tmpfile must return the inode");
    let after = quota(&sb, qid);
    assert_eq!(after.dqb_curinodes, base.dqb_curinodes, "failed i_op tmpfile must release inode quota");
    assert_eq!(after.dqb_curspace, base.dqb_curspace, "failed i_op tmpfile must not change block quota");
}

#[test]
fn failed_create_cleanup_keeps_charge_until_recoverable_inode_is_reclaimed() {
    common::boot_hosted_pmm();
    let (fs, sb) = mount_result(seeded_quota_disk()).unwrap();
    set_project_dir(&fs, b"/proj", 123);
    let qid = Kqid::project(123);
    let before = quota(&sb, qid);
    let dir = fs.state().lookup_inode_any(b"/proj").unwrap();
    let m = &fs.state().mount;
    let free = m.state_free_inodes();
    m.begin_batch();
    m.fail_inode_write_for_tests(dir.ino() as u32, 0);
    m.fail_next_free_block_for_tests();
    assert!(dir.mkdir("unpublished", 0o755, &CreateCtx::root()).is_err());
    assert!(dir.lookup("unpublished").is_err());
    let orphan = m.read_sb_last_orphan().unwrap();
    assert_ne!(orphan, 0, "failed cleanup must retain a recovery owner");
    assert_eq!(m.state_free_inodes(), free - 1);
    let partial = quota(&sb, qid);
    assert_eq!(partial.dqb_curinodes, before.dqb_curinodes + 1,
        "a recoverable allocated inode must retain its charge");
    assert!(partial.dqb_curspace > before.dqb_curspace);
    fs.state().free_orphan_inode(orphan).unwrap();
    assert_eq!(m.state_free_inodes(), free);
    let after = quota(&sb, qid);
    assert_eq!((after.dqb_curinodes, after.dqb_curspace), (before.dqb_curinodes, before.dqb_curspace));
}
