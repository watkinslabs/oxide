extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;

use block::BlockDevice;
use vfs::fs::FileSystem;
use vfs::{CreateCtx, Kqid, SuperBlock, VfsError};

fn mount_result(disk: Arc<dyn BlockDevice>)
    -> vfs::KResult<(Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>, Arc<dyn BlockDevice>)>
{
    let m = ext4::rootfs::Ext4Mount::open(disk.clone()).expect("Ext4Mount::open");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb_result(fs, root, 0xE471_F1A6, String::from("ext4"))?;
    Ok((m, sb, disk))
}

fn assert_quota_fault_still_armed(sb: &SuperBlock, qid: Kqid) {
    let before = vfs::quota_getquota(sb, qid).expect("quota before fault probe");
    assert_eq!(vfs::quota_setquota(sb, qid, before), Err(VfsError::Eio),
        "failed namespace mutation must not dirty quota");
    assert_eq!(vfs::quota_getquota(sb, qid).expect("quota after fault probe"), before);
}

fn check_media(sb: &SuperBlock, disk: &Arc<dyn BlockDevice>, label: &str) {
    vfs::quota_sync(sb, vfs::QuotaType::Project).expect("sync namespace failure quota");
    sb.sync_fs(true).expect("checkpoint namespace failure image");
    common::project_quota::check_image(&common::project_quota::snapshot(disk), label);
}

#[test]
fn rename_overwrite_inode_write_failure_never_releases_destination_quota() {
    common::boot_hosted_pmm();
    let (m, sb, disk) = mount_result(common::project_quota::disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let src = m.state().create_at(b"/rename-recharge-src.txt", 0o644).expect("create source");
    let dst = m.state().create_at(b"/rename-recharge-dst.txt", 0o644).expect("create dest");
    let src_ino = src.ino() as u32;
    let dst_ino = dst.ino() as u32;
    let before_dst_raw = m.state().mount.read_inode(dst_ino).expect("raw dest before");
    let before_free_blocks = m.state().mount.state_free_blocks();
    let before_free_inodes = m.state().mount.state_free_inodes();
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    drop(src);
    drop(dst);

    m.state().mount.fail_next_quota_mark_dirty_for_tests();
    m.state().mount.fail_next_inode_write_for_tests();
    let err = m.state().rename_at(b"/rename-recharge-src.txt", b"/rename-recharge-dst.txt")
        .expect_err("injected rename inode write failure");

    assert_eq!(err, VfsError::Eio);
    assert_eq!(m.state().lookup_path(b"/rename-recharge-src.txt"), Some(src_ino));
    assert_eq!(m.state().lookup_path(b"/rename-recharge-dst.txt"), Some(dst_ino));
    assert_eq!(m.state().mount.state_free_blocks(), before_free_blocks);
    assert_eq!(m.state().mount.state_free_inodes(), before_free_inodes);
    let after_dst_raw = m.state().mount.read_inode(dst_ino).expect("raw dest after");
    assert_eq!(after_dst_raw.links_count, before_dst_raw.links_count);
    assert_eq!(after_dst_raw.size, before_dst_raw.size);
    assert_eq!(after_dst_raw.i_blocks, before_dst_raw.i_blocks);
    let after_q = vfs::quota_getquota(&sb, qid).expect("quota after");
    assert_eq!(after_q.dqb_curinodes, before_q.dqb_curinodes);
    assert_eq!(after_q.dqb_curspace, before_q.dqb_curspace);
    assert_quota_fault_still_armed(&sb, qid);
    check_media(&sb, &disk, "path-rename-write-failure");
}

#[test]
fn vfs_rename_overwrite_inode_write_failure_never_releases_destination_quota() {
    common::boot_hosted_pmm();
    let (m, sb, disk) = mount_result(common::project_quota::disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let root = sb.s_root_inode().expect("root inode");
    let src = root.create_child("iop-rename-recharge-src.txt", 0o644, &CreateCtx::root()).expect("create source");
    let dst = root.create_child("iop-rename-recharge-dst.txt", 0o644, &CreateCtx::root()).expect("create dest");
    let src_ino = src.ino() as u32;
    let dst_ino = dst.ino() as u32;
    let before_dst_raw = m.state().mount.read_inode(dst_ino).expect("raw dest before");
    let before_free_blocks = m.state().mount.state_free_blocks();
    let before_free_inodes = m.state().mount.state_free_inodes();
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");

    m.state().mount.fail_next_quota_mark_dirty_for_tests();
    m.state().mount.fail_next_inode_write_for_tests();
    let err = root.rename_child("iop-rename-recharge-src.txt", &root, "iop-rename-recharge-dst.txt", 0, &CreateCtx::root())
        .expect_err("injected rename inode write failure");

    assert_eq!(err, VfsError::Eio);
    assert_eq!(m.state().lookup_path(b"/iop-rename-recharge-src.txt"), Some(src_ino));
    assert_eq!(m.state().lookup_path(b"/iop-rename-recharge-dst.txt"), Some(dst_ino));
    assert_eq!(root.lookup("iop-rename-recharge-src.txt").expect("source remains").ino(), src.ino());
    assert_eq!(root.lookup("iop-rename-recharge-dst.txt").expect("dest remains").ino(), dst.ino());
    assert_eq!(dst.nlink(), before_dst_raw.links_count.into(), "failed overwrite keeps cached dest linked");
    assert_eq!(m.state().mount.state_free_blocks(), before_free_blocks);
    assert_eq!(m.state().mount.state_free_inodes(), before_free_inodes);
    let after_dst_raw = m.state().mount.read_inode(dst_ino).expect("raw dest after");
    assert_eq!(after_dst_raw.links_count, before_dst_raw.links_count);
    assert_eq!(after_dst_raw.size, before_dst_raw.size);
    assert_eq!(after_dst_raw.i_blocks, before_dst_raw.i_blocks);
    let after_q = vfs::quota_getquota(&sb, qid).expect("quota after");
    assert_eq!(after_q.dqb_curinodes, before_q.dqb_curinodes);
    assert_eq!(after_q.dqb_curspace, before_q.dqb_curspace);
    assert_quota_fault_still_armed(&sb, qid);
    check_media(&sb, &disk, "vfs-rename-write-failure");
}

#[test]
fn final_unlink_inode_write_failure_never_releases_quota() {
    common::boot_hosted_pmm();
    let (m, sb, disk) = mount_result(common::project_quota::disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let file = m.state().create_at(b"/unlink-recharge.txt", 0o644).expect("create file");
    let ino = file.ino() as u32;
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_free_inodes = m.state().mount.state_free_inodes();
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    drop(file);

    m.state().mount.fail_next_quota_mark_dirty_for_tests();
    m.state().mount.fail_next_inode_write_for_tests();
    let err = m.state().unlink_at(b"/unlink-recharge.txt").expect_err("injected unlink inode write failure");

    assert_eq!(err, VfsError::Eio);
    assert_eq!(m.state().lookup_path(b"/unlink-recharge.txt"), Some(ino));
    assert_eq!(m.state().mount.state_free_inodes(), before_free_inodes);
    let after_raw = m.state().mount.read_inode(ino).expect("raw after");
    assert_eq!(after_raw.links_count, before_raw.links_count);
    let after_q = vfs::quota_getquota(&sb, qid).expect("quota after");
    assert_eq!(after_q.dqb_curinodes, before_q.dqb_curinodes);
    assert_eq!(after_q.dqb_curspace, before_q.dqb_curspace);
    assert_quota_fault_still_armed(&sb, qid);
    check_media(&sb, &disk, "path-unlink-write-failure");
}

#[test]
fn final_rmdir_inode_write_failure_never_releases_quota() {
    common::boot_hosted_pmm();
    let (m, sb, disk) = mount_result(common::project_quota::disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    m.state().mkdir_at(b"/rmdir-recharge", 0o755).expect("mkdir");
    let ino = m.state().lookup_path(b"/rmdir-recharge").expect("lookup dir");
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_free_inodes = m.state().mount.state_free_inodes();
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");

    m.state().mount.fail_next_quota_mark_dirty_for_tests();
    m.state().mount.fail_next_inode_write_for_tests();
    let err = m.state().rmdir_at(b"/rmdir-recharge").expect_err("injected rmdir inode write failure");

    assert_eq!(err, VfsError::Eio);
    assert_eq!(m.state().lookup_path(b"/rmdir-recharge"), Some(ino));
    assert_eq!(m.state().mount.state_free_inodes(), before_free_inodes);
    let after_raw = m.state().mount.read_inode(ino).expect("raw after");
    assert_eq!(after_raw.links_count, before_raw.links_count);
    let after_q = vfs::quota_getquota(&sb, qid).expect("quota after");
    assert_eq!(after_q.dqb_curinodes, before_q.dqb_curinodes);
    assert_eq!(after_q.dqb_curspace, before_q.dqb_curspace);
    assert_quota_fault_still_armed(&sb, qid);
    check_media(&sb, &disk, "path-rmdir-write-failure");
}

#[test]
fn vfs_final_unlink_inode_write_failure_never_releases_quota() {
    common::boot_hosted_pmm();
    let (m, sb, disk) = mount_result(common::project_quota::disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let root = sb.s_root_inode().expect("root inode");
    let file = root.create_child("iop-unlink-recharge.txt", 0o644, &CreateCtx::root()).expect("create file");
    let ino = file.ino() as u32;
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_free_inodes = m.state().mount.state_free_inodes();
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");

    m.state().mount.fail_next_quota_mark_dirty_for_tests();
    m.state().mount.fail_next_inode_write_for_tests();
    let err = root.unlink_child("iop-unlink-recharge.txt").expect_err("injected vfs unlink inode write failure");

    assert_eq!(err, VfsError::Eio);
    assert_eq!(m.state().lookup_path(b"/iop-unlink-recharge.txt"), Some(ino));
    assert_eq!(root.lookup("iop-unlink-recharge.txt").expect("source remains").ino(), file.ino());
    assert_eq!(file.nlink(), before_raw.links_count.into());
    assert_eq!(m.state().mount.state_free_inodes(), before_free_inodes);
    let after_q = vfs::quota_getquota(&sb, qid).expect("quota after");
    assert_eq!(after_q.dqb_curinodes, before_q.dqb_curinodes);
    assert_eq!(after_q.dqb_curspace, before_q.dqb_curspace);
    assert_quota_fault_still_armed(&sb, qid);
    check_media(&sb, &disk, "vfs-unlink-write-failure");
}

#[test]
fn vfs_final_rmdir_inode_write_failure_never_releases_quota() {
    common::boot_hosted_pmm();
    let (m, sb, disk) = mount_result(common::project_quota::disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let root = sb.s_root_inode().expect("root inode");
    let dir = root.mkdir("iop-rmdir-recharge", 0o755, &CreateCtx::root()).expect("mkdir");
    let ino = dir.ino() as u32;
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_free_inodes = m.state().mount.state_free_inodes();
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");

    m.state().mount.fail_next_quota_mark_dirty_for_tests();
    m.state().mount.fail_next_inode_write_for_tests();
    let err = root.rmdir("iop-rmdir-recharge").expect_err("injected vfs rmdir inode write failure");

    assert_eq!(err, VfsError::Eio);
    assert_eq!(m.state().lookup_path(b"/iop-rmdir-recharge"), Some(ino));
    assert_eq!(root.lookup("iop-rmdir-recharge").expect("dir remains").ino(), dir.ino());
    assert_eq!(dir.nlink(), before_raw.links_count.into());
    assert_eq!(m.state().mount.state_free_inodes(), before_free_inodes);
    let after_q = vfs::quota_getquota(&sb, qid).expect("quota after");
    assert_eq!(after_q.dqb_curinodes, before_q.dqb_curinodes);
    assert_eq!(after_q.dqb_curspace, before_q.dqb_curspace);
    assert_quota_fault_still_armed(&sb, qid);
    check_media(&sb, &disk, "vfs-rmdir-write-failure");
}
