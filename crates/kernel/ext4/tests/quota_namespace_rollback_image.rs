extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;

use block::BlockDevice;
use vfs::fs::FileSystem;
use vfs::{CreateCtx, Kqid, SuperBlock, VfsError};

fn quota_disk() -> Arc<dyn BlockDevice> {
    common::project_quota::disk()
}

fn mount_result(disk: Arc<dyn BlockDevice>)
    -> vfs::KResult<(Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>, Arc<dyn BlockDevice>)>
{
    let m = ext4::rootfs::Ext4Mount::open(disk.clone()).expect("Ext4Mount::open");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb_result(fs, root, 0xE471_F1A6, String::from("ext4"))?;
    Ok((m, sb, disk))
}

fn check_media(sb: &SuperBlock, disk: &Arc<dyn BlockDevice>, label: &str) {
    sb.sync_fs(true).expect("checkpoint namespace rollback image");
    common::project_quota::check_image(&common::project_quota::snapshot(disk), label);
}

#[path = "quota_namespace_rollback_image/tests/inode.rs"]
mod inode;
#[path = "quota_namespace_rollback_image/tests/dir.rs"]
mod dir;
#[path = "quota_namespace_rollback_image/tests/rename.rs"]
mod rename;
