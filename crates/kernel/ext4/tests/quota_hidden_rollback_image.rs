extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;

use block::BlockDevice;
use vfs::fs::FileSystem;
use vfs::superblock::SB_RDONLY;
use vfs::{SuperBlock, VfsError};

fn valid_user_group_invalid_project_disk() -> Arc<dyn BlockDevice> {
    let disk = common::project_quota::all_hidden_disk();
    let m = ext4::rootfs::Ext4Mount::open(disk.clone()).expect("open formatted quota image");
    let ino = m.state().mount.sb.prj_quota_inum;
    m.state().mount.truncate_inode(ino, 0).expect("truncate project quota file");
    m.state().mount.write_at(ino, 0, &[0]).expect("corrupt only project quota header");
    disk
}

fn open_fs(disk: Arc<dyn BlockDevice>) -> (Arc<ext4::rootfs::Ext4Mount>, Arc<dyn FileSystem>, Option<vfs::InodeHold>) {
    let m = ext4::rootfs::Ext4Mount::open(disk).expect("Ext4Mount::open");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    (m, fs, root)
}

fn mount_readonly_result(disk: Arc<dyn BlockDevice>) -> vfs::KResult<(Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>)> {
    let (m, fs, root) = open_fs(disk);
    let sb = common::realize_sb_readonly_result(fs, root, 0xE471_F1A6, String::from("ext4"))?;
    Ok((m, sb))
}

#[test]
fn hidden_quota_mount_later_class_failure_surfaces_prior_quota_off_failure() {
    common::boot_hosted_pmm();
    let (m, fs, root) = open_fs(valid_user_group_invalid_project_disk());
    m.state().mount.fail_next_quota_info_write_for_tests();

    let err = match common::realize_sb_result(fs, root, 0xE471_F1A6, String::from("ext4")) {
        Ok(_) => panic!("mount realization succeeds"),
        Err(e) => e,
    };

    assert_eq!(err, VfsError::Eio);
}

#[test]
fn hidden_quota_ro_to_rw_remount_later_class_failure_surfaces_prior_quota_off_failure() {
    common::boot_hosted_pmm();
    let (m, sb) = mount_readonly_result(valid_user_group_invalid_project_disk()).expect("RO mount");
    assert!(sb.is_readonly(), "fixture starts read-only");
    assert!(!sb.s_dquot.is_enabled(vfs::QuotaType::User));
    assert!(!sb.s_dquot.is_enabled(vfs::QuotaType::Group));
    assert!(!sb.s_dquot.is_enabled(vfs::QuotaType::Project));
    m.state().mount.fail_next_quota_info_write_for_tests();

    assert_eq!(sb.reconfigure_super(0, SB_RDONLY, ""), Err(VfsError::Eio));

    assert!(sb.is_readonly(), "failed remount leaves SB_RDONLY set");
    assert!(!sb.s_dquot.is_enabled(vfs::QuotaType::Project), "later failed class stays inactive");
}
