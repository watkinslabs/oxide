extern crate alloc;
mod common;
#[path = "quota_cleanup_failures_image/abort.rs"]
mod abort;

use std::sync::Arc;
use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
const SECTOR: u32 = 512;
use sync::TaskList;
use vfs::{fs::FileSystem, Kqid, SuperBlock};

fn shared_disk_from(image: Vec<u8>) -> Arc<dyn BlockDevice> {
    let disk: Arc<dyn BlockDevice> = MemDisk::<TaskList>::new(512, (image.len() / 512) as u64);
    let mut write = BlockRequest::new_write(0, (image.len() / 512) as u32, image);
    disk.submit_sync(&mut write).unwrap();
    disk
}

fn mount_result(disk: Arc<dyn BlockDevice>) -> vfs::KResult<(Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>)> {
    let fs = ext4::rootfs::Ext4Mount::open(disk).unwrap();
    let filesystem: Arc<dyn FileSystem> = fs.clone();
    let sb = common::realize_sb_result(filesystem.clone(), filesystem.root(), 0xE471_F1B0, "ext4".into())?;
    Ok((fs, sb))
}

#[test]
fn metadata_quota_denial_uses_allocation_free_conversion_and_survives_reopen() {
    common::boot_hosted_pmm();
    let disk = shared_disk_from(common::project_quota::image());
    let (fs, sb) = mount_result(disk.clone()).unwrap();
    let inode = fs.state().create_at(b"/conversion", 0o644).unwrap();
    let ino = inode.ino() as u32;
    let mount = &fs.state().mount;
    let bs = u64::from(mount.sb.block_size);
    for (start, count) in [(0, 1), (4, 1), (8, 1), (12, 40)] {
        mount.fallocate_inode(ino, start * bs, count * bs, false).unwrap();
    }
    let before = mount.read_inode(ino).unwrap();
    assert_eq!(ext4::parse_extent_header(&before.i_block).unwrap().depth, 0);
    assert_eq!(mount.extent_map(ino).unwrap().len(), 4);
    let qid = Kqid::project(0);
    let usage = vfs::quota_getquota(&sb, qid).unwrap();
    vfs::quota_setquota(&sb, qid, vfs::MemDqblk {
        dqb_bhardlimit: usage.dqb_curspace, ..usage
    }).unwrap();
    vfs::quota_enable_limits(&sb, vfs::QuotaType::Project).unwrap();
    sb.sync_fs(true).unwrap();
    let free = mount.state_free_blocks();
    mount.write_at(ino, 13 * bs, &[0x5A]).expect("quota-denied split falls back without allocation");
    let after = mount.read_inode(ino).unwrap();
    assert_eq!(after.i_blocks, before.i_blocks);
    assert_eq!(after.size, before.size);
    assert_eq!(mount.state_free_blocks(), free);
    assert_eq!(vfs::quota_getquota(&sb, qid).unwrap().dqb_curspace, usage.dqb_curspace);
    assert_eq!(ext4::parse_extent_header(&after.i_block).unwrap().depth, 0);
    sb.sync_fs(true).unwrap();
    let bytes = abort::snapshot(&disk);
    abort::check_media(&bytes, ino);
    let (reopened, reopened_sb) = mount_result(shared_disk_from(bytes)).unwrap();
    assert_eq!(reopened.state().mount.extent_map(ino).unwrap(), mount.extent_map(ino).unwrap());
    assert_eq!(reopened.state().mount.read_inode(ino).unwrap().i_blocks, before.i_blocks);
    assert_eq!(vfs::quota_getquota(&reopened_sb, qid).unwrap().dqb_curspace, usage.dqb_curspace);
    let raw = reopened.state().mount.read_inode(ino).unwrap();
    for block in 12..52 {
        let contents = reopened.state().mount.read_file_block(&raw, block).unwrap();
        assert_eq!(contents[0], if block == 13 { 0x5A } else { 0 });
        assert!(contents[1..].iter().all(|&byte| byte == 0));
    }
}
