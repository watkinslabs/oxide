extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;

use block::BlockDevice;
use vfs::fs::FileSystem;
use vfs::inode::FS_PROJINHERIT_FL;
use vfs::{CreateCtx, FileAttr, FileType, Kqid, SuperBlock, VfsError};

fn mount_result(disk: Arc<dyn BlockDevice>)
    -> vfs::KResult<(Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>, Arc<dyn BlockDevice>)>
{
    let m = ext4::rootfs::Ext4Mount::open(disk.clone()).expect("Ext4Mount::open");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb_result(fs, root, 0xE471_F1A6, String::from("ext4"))?;
    Ok((m, sb, disk))
}

fn set_project_dir(m: &Arc<ext4::rootfs::Ext4Mount>, path: &[u8], projid: u32) {
    m.state().mkdir_at(path, 0o755).expect("mkdir project dir");
    let dir = m.state().lookup_inode_any(path).expect("lookup project dir");
    let flags = dir.fileattr_get().expect("project dir attrs").flags;
    dir.fileattr_set(&FileAttr { flags: flags | FS_PROJINHERIT_FL, fsx_projid: projid, ..Default::default() })
        .expect("set project inherit");
}

fn curinodes(sb: &SuperBlock, qid: Kqid) -> u64 {
    vfs::quota_getquota(sb, qid).expect("quota record").dqb_curinodes
}

fn check_media(sb: &SuperBlock, disk: &Arc<dyn BlockDevice>, label: &str) {
    vfs::quota_sync(sb, vfs::QuotaType::Project).expect("sync whiteout quota");
    sb.sync_fs(true).expect("checkpoint whiteout image");
    common::project_quota::check_image(&common::project_quota::snapshot(disk), label);
}

#[test]
fn whiteout_rename_charges_project_inode_quota() {
    common::boot_hosted_pmm();
    let (m, sb, disk) = mount_result(common::project_quota::disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let baseline = curinodes(&sb, qid);

    m.state().create_at(b"/wo-src.txt", 0o644).expect("create source");
    assert_eq!(curinodes(&sb, qid), baseline + 1);

    m.state().whiteout_at(b"/wo-src.txt", b"/wo-dst.txt").expect("whiteout rename");

    let src = m.state().lookup_inode_any(b"/wo-src.txt").expect("whiteout source");
    let dst = m.state().lookup_inode_any(b"/wo-dst.txt").expect("whiteout dest");
    assert_eq!(src.file_type(), FileType::CharDev, "source becomes whiteout");
    assert_eq!(src.rdev(), 0, "whiteout rdev is 0:0");
    assert_eq!(dst.file_type(), FileType::Regular, "dest gets moved source inode");
    assert_eq!(curinodes(&sb, qid), baseline + 2);
    check_media(&sb, &disk, "whiteout-charge");
}

#[test]
fn whiteout_rejects_cross_project_inherit_destination_without_quota_change() {
    common::boot_hosted_pmm();
    let (m, sb, disk) = mount_result(common::project_quota::disk()).expect("rw mount with hidden quota");
    let qid_a = Kqid::project(10);
    let qid_b = Kqid::project(20);
    set_project_dir(&m, b"/wo-proj-a", 10);
    set_project_dir(&m, b"/wo-proj-b", 20);
    let src = m.state().create_at(b"/wo-proj-a/src", 0o644).expect("create source");
    let src_ino = src.ino() as u32;
    let before_a = vfs::quota_getquota(&sb, qid_a).expect("project a before");
    let before_b = vfs::quota_getquota(&sb, qid_b).expect("project b before");
    drop(src);

    assert_eq!(
        m.state().whiteout_at(b"/wo-proj-a/src", b"/wo-proj-b/dst"),
        Err(vfs::VfsError::Exdev),
    );

    assert_eq!(m.state().lookup_path(b"/wo-proj-a/src"), Some(src_ino));
    assert!(m.state().lookup_inode_any(b"/wo-proj-b/dst").is_none(), "failed whiteout creates no dest");
    assert_eq!(m.state().lookup_inode_any(b"/wo-proj-a/src").expect("source remains").file_type(), FileType::Regular);
    let after_a = vfs::quota_getquota(&sb, qid_a).expect("project a after");
    let after_b = vfs::quota_getquota(&sb, qid_b).expect("project b after");
    assert_eq!(after_a.dqb_curinodes, before_a.dqb_curinodes);
    assert_eq!(after_a.dqb_curspace, before_a.dqb_curspace);
    assert_eq!(after_b.dqb_curinodes, before_b.dqb_curinodes);
    assert_eq!(after_b.dqb_curspace, before_b.dqb_curspace);
    check_media(&sb, &disk, "whiteout-cross-project");
}

#[test]
fn whiteout_rename_edquot_leaves_names_and_quota_unchanged() {
    common::boot_hosted_pmm();
    let (m, sb, disk) = mount_result(common::project_quota::disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);

    m.state().create_at(b"/wo-edquot-src.txt", 0o644).expect("create source");
    let mut before = vfs::quota_getquota(&sb, qid).expect("quota before EDQUOT");
    before.dqb_bhardlimit = 100;
    before.dqb_ihardlimit = before.dqb_curinodes;
    vfs::quota_setquota(&sb, qid, before).expect("set inode hardlimit at current usage");
    vfs::quota_enable_limits(&sb, vfs::QuotaType::Project).expect("enable project limits");

    assert_eq!(
        m.state().whiteout_at(b"/wo-edquot-src.txt", b"/wo-edquot-dst.txt"),
        Err(vfs::VfsError::Edquot),
    );

    let src = m.state().lookup_inode_any(b"/wo-edquot-src.txt").expect("source remains");
    assert_eq!(src.file_type(), FileType::Regular, "failed whiteout leaves source regular");
    assert!(m.state().lookup_inode_any(b"/wo-edquot-dst.txt").is_none(), "failed whiteout creates no dest");
    assert_eq!(vfs::quota_getquota(&sb, qid).expect("quota after EDQUOT"), before);
    check_media(&sb, &disk, "whiteout-edquot");
}

#[test]
fn vfs_whiteout_rename_edquot_leaves_names_and_quota_unchanged() {
    common::boot_hosted_pmm();
    let (m, sb, disk) = mount_result(common::project_quota::disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let root = sb.s_root_inode().expect("root inode");

    let src = root.create_child("iop-wo-edquot-src.txt", 0o644, &CreateCtx::root()).expect("create source");
    let mut before = vfs::quota_getquota(&sb, qid).expect("quota before EDQUOT");
    before.dqb_bhardlimit = 100;
    before.dqb_ihardlimit = before.dqb_curinodes;
    vfs::quota_setquota(&sb, qid, before).expect("set inode hardlimit at current usage");
    vfs::quota_enable_limits(&sb, vfs::QuotaType::Project).expect("enable project limits");

    assert_eq!(
        root.rename_child("iop-wo-edquot-src.txt", &root, "iop-wo-edquot-dst.txt", vfs::namei::RENAME_WHITEOUT, &CreateCtx::root()),
        Err(vfs::VfsError::Edquot),
    );

    let src_after = root.lookup("iop-wo-edquot-src.txt").expect("source remains");
    assert_eq!(src_after.ino(), src.ino());
    assert_eq!(src_after.file_type(), FileType::Regular, "failed whiteout leaves source regular");
    assert!(m.state().lookup_inode_any(b"/iop-wo-edquot-dst.txt").is_none(), "failed whiteout creates no dest");
    assert_eq!(vfs::quota_getquota(&sb, qid).expect("quota after EDQUOT"), before);
    check_media(&sb, &disk, "vfs-whiteout-edquot");
}

#[test]
fn whiteout_overwrite_quota_allocation_failure_preserves_namespace_and_project_quota() {
    common::boot_hosted_pmm();
    let (m, sb, disk) = mount_result(common::project_quota::disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let src = m.state().create_at(b"/wo-quota-src.txt", 0o644).expect("create source");
    let dst = m.state().create_at(b"/wo-quota-dst.txt", 0o644).expect("create dest");
    let src_ino = src.ino() as u32;
    let dst_ino = dst.ino() as u32;
    let before_dst_raw = m.state().mount.read_inode(dst_ino).expect("raw dest before");
    let before_free_blocks = m.state().mount.state_free_blocks();
    let before_free_inodes = m.state().mount.state_free_inodes();
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    drop(src);
    drop(dst);

    m.state().mount.fail_next_quota_mark_dirty_for_tests();
    let err = m.state().whiteout_at(b"/wo-quota-src.txt", b"/wo-quota-dst.txt").expect_err("whiteout quota allocation failure");

    assert_eq!(err, VfsError::Eio);
    assert_eq!(m.state().lookup_path(b"/wo-quota-src.txt"), Some(src_ino));
    assert_eq!(m.state().lookup_path(b"/wo-quota-dst.txt"), Some(dst_ino));
    assert_eq!(m.state().lookup_inode_any(b"/wo-quota-src.txt").expect("source remains").file_type(), FileType::Regular);
    assert_eq!(m.state().lookup_inode_any(b"/wo-quota-dst.txt").expect("dest remains").file_type(), FileType::Regular);
    assert_eq!(m.state().mount.state_free_blocks(), before_free_blocks);
    assert_eq!(m.state().mount.state_free_inodes(), before_free_inodes);
    let after_dst_raw = m.state().mount.read_inode(dst_ino).expect("raw dest after");
    assert_eq!(after_dst_raw.links_count, before_dst_raw.links_count);
    assert_eq!(after_dst_raw.size, before_dst_raw.size);
    assert_eq!(after_dst_raw.i_blocks, before_dst_raw.i_blocks);
    let after_q = vfs::quota_getquota(&sb, qid).expect("quota after");
    assert_eq!(after_q.dqb_curinodes, before_q.dqb_curinodes);
    assert_eq!(after_q.dqb_curspace, before_q.dqb_curspace);
    check_media(&sb, &disk, "whiteout-allocation-failure");
}

#[test]
fn vfs_whiteout_overwrite_quota_allocation_failure_preserves_namespace_and_project_quota() {
    common::boot_hosted_pmm();
    let (m, sb, disk) = mount_result(common::project_quota::disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let root = sb.s_root_inode().expect("root inode");
    let src = root.create_child("iop-wo-quota-src.txt", 0o644, &CreateCtx::root()).expect("create source");
    let dst = root.create_child("iop-wo-quota-dst.txt", 0o644, &CreateCtx::root()).expect("create dest");
    let src_ino = src.ino() as u32;
    let dst_ino = dst.ino() as u32;
    let before_dst_raw = m.state().mount.read_inode(dst_ino).expect("raw dest before");
    let before_free_blocks = m.state().mount.state_free_blocks();
    let before_free_inodes = m.state().mount.state_free_inodes();
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");

    m.state().mount.fail_next_quota_mark_dirty_for_tests();
    let err = root.rename_child("iop-wo-quota-src.txt", &root, "iop-wo-quota-dst.txt", vfs::namei::RENAME_WHITEOUT, &CreateCtx::root())
        .expect_err("whiteout quota allocation failure");

    assert_eq!(err, VfsError::Eio);
    assert_eq!(m.state().lookup_path(b"/iop-wo-quota-src.txt"), Some(src_ino));
    assert_eq!(m.state().lookup_path(b"/iop-wo-quota-dst.txt"), Some(dst_ino));
    assert_eq!(root.lookup("iop-wo-quota-src.txt").expect("source remains").ino(), src.ino());
    assert_eq!(root.lookup("iop-wo-quota-dst.txt").expect("dest remains").ino(), dst.ino());
    assert_eq!(root.lookup("iop-wo-quota-src.txt").expect("source remains").file_type(), FileType::Regular);
    assert_eq!(root.lookup("iop-wo-quota-dst.txt").expect("dest remains").file_type(), FileType::Regular);
    assert_eq!(dst.nlink(), 1, "failed overwrite keeps cached dest linked");
    assert_eq!(m.state().mount.state_free_blocks(), before_free_blocks);
    assert_eq!(m.state().mount.state_free_inodes(), before_free_inodes);
    let after_dst_raw = m.state().mount.read_inode(dst_ino).expect("raw dest after");
    assert_eq!(after_dst_raw.links_count, before_dst_raw.links_count);
    assert_eq!(after_dst_raw.size, before_dst_raw.size);
    assert_eq!(after_dst_raw.i_blocks, before_dst_raw.i_blocks);
    let after_q = vfs::quota_getquota(&sb, qid).expect("quota after");
    assert_eq!(after_q.dqb_curinodes, before_q.dqb_curinodes);
    assert_eq!(after_q.dqb_curspace, before_q.dqb_curspace);
    check_media(&sb, &disk, "vfs-whiteout-allocation-failure");
}

#[test]
fn whiteout_publication_failure_releases_unpublished_inode_despite_quota_dirty_failure() {
    common::boot_hosted_pmm();
    let (m, sb, disk) = mount_result(common::project_quota::disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let src = m.state().create_at(b"/wo-cleanup-src.txt", 0o644).expect("create source");
    let src_ino = src.ino() as u32;
    let before_src_raw = m.state().mount.read_inode(src_ino).expect("raw source before");
    let before_free_blocks = m.state().mount.state_free_blocks();
    let before_free_inodes = m.state().mount.state_free_inodes();
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");
    drop(src);

    m.state().mount.fail_quota_mark_dirty_after_for_tests(1);
    m.state().mount.fail_next_inode_write_for_tests();
    let err = m.state().whiteout_at(b"/wo-cleanup-src.txt", b"/wo-cleanup-dst.txt")
        .expect_err("injected whiteout inode write failure");

    assert_eq!(err, VfsError::Eio);
    assert_eq!(m.state().lookup_path(b"/wo-cleanup-src.txt"), Some(src_ino));
    assert!(m.state().lookup_inode_any(b"/wo-cleanup-dst.txt").is_none(), "failed whiteout creates no dest");
    assert_eq!(m.state().lookup_inode_any(b"/wo-cleanup-src.txt").expect("source remains").file_type(), FileType::Regular);
    assert_eq!(m.state().mount.state_free_blocks(), before_free_blocks);
    assert_eq!(m.state().mount.state_free_inodes(), before_free_inodes);
    let after_src_raw = m.state().mount.read_inode(src_ino).expect("raw source after");
    assert_eq!(after_src_raw.links_count, before_src_raw.links_count);
    assert_eq!(after_src_raw.size, before_src_raw.size);
    assert_eq!(after_src_raw.i_blocks, before_src_raw.i_blocks);
    let after_q = vfs::quota_getquota(&sb, qid).expect("quota after");
    assert_eq!(after_q.dqb_curinodes, before_q.dqb_curinodes);
    assert_eq!(after_q.dqb_curspace, before_q.dqb_curspace);
    check_media(&sb, &disk, "whiteout-publication-failure");
}

#[test]
fn vfs_whiteout_publication_failure_releases_unpublished_inode_despite_quota_dirty_failure() {
    common::boot_hosted_pmm();
    let (m, sb, disk) = mount_result(common::project_quota::disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let root = sb.s_root_inode().expect("root inode");
    let src = root.create_child("iop-wo-cleanup-src.txt", 0o644, &CreateCtx::root()).expect("create source");
    let src_ino = src.ino() as u32;
    let before_src_raw = m.state().mount.read_inode(src_ino).expect("raw source before");
    let before_free_blocks = m.state().mount.state_free_blocks();
    let before_free_inodes = m.state().mount.state_free_inodes();
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");

    m.state().mount.fail_quota_mark_dirty_after_for_tests(1);
    m.state().mount.fail_next_inode_write_for_tests();
    let err = root.rename_child("iop-wo-cleanup-src.txt", &root, "iop-wo-cleanup-dst.txt", vfs::namei::RENAME_WHITEOUT, &CreateCtx::root())
        .expect_err("injected whiteout inode write failure");

    assert_eq!(err, VfsError::Eio);
    assert_eq!(m.state().lookup_path(b"/iop-wo-cleanup-src.txt"), Some(src_ino));
    assert!(m.state().lookup_inode_any(b"/iop-wo-cleanup-dst.txt").is_none(), "failed whiteout creates no dest");
    assert_eq!(root.lookup("iop-wo-cleanup-src.txt").expect("source remains").ino(), src.ino());
    assert_eq!(root.lookup("iop-wo-cleanup-src.txt").expect("source remains").file_type(), FileType::Regular);
    assert_eq!(m.state().mount.state_free_blocks(), before_free_blocks);
    assert_eq!(m.state().mount.state_free_inodes(), before_free_inodes);
    let after_src_raw = m.state().mount.read_inode(src_ino).expect("raw source after");
    assert_eq!(after_src_raw.links_count, before_src_raw.links_count);
    assert_eq!(after_src_raw.size, before_src_raw.size);
    assert_eq!(after_src_raw.i_blocks, before_src_raw.i_blocks);
    let after_q = vfs::quota_getquota(&sb, qid).expect("quota after");
    assert_eq!(after_q.dqb_curinodes, before_q.dqb_curinodes);
    assert_eq!(after_q.dqb_curspace, before_q.dqb_curspace);
    check_media(&sb, &disk, "vfs-whiteout-publication-failure");
}
