extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;

use block::BlockDevice;
use vfs::fs::FileSystem;
use vfs::{Kqid, SuperBlock};

fn hosted_realtime_ns() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .expect("host realtime after epoch").as_nanos() as u64
}

fn mount_result(disk: Arc<dyn BlockDevice>)
    -> vfs::KResult<(Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>, Arc<dyn BlockDevice>)>
{
    vfs::inode_times::set_realtime_provider(hosted_realtime_ns);
    let m = ext4::rootfs::Ext4Mount::open(disk.clone()).expect("Ext4Mount::open");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb_result(fs, root, 0xE471_F1B0, String::from("ext4"))?;
    Ok((m, sb, disk))
}

fn check_media(sb: &SuperBlock, disk: &Arc<dyn BlockDevice>, label: &str) {
    vfs::quota_sync(sb, vfs::QuotaType::Project).expect("sync orphan release quota");
    sb.sync_fs(true).expect("checkpoint orphan release image");
    common::project_quota::check_image(&common::project_quota::snapshot(disk), label);
}

fn inode_allocated(m: &ext4::Mount, ino: u32) -> bool {
    let group = (ino - 1) / m.sb.inodes_per_group;
    let index = (ino - 1) % m.sb.inodes_per_group;
    let descriptor = m.group_desc(group).unwrap();
    let bitmap = m.read_meta_byte_range(descriptor.inode_bitmap * u64::from(m.sb.block_size), m.sb.block_size as usize).unwrap();
    bitmap[index as usize / 8] & (1 << (index % 8)) != 0
}

#[test]
fn tmpfile_orphan_free_commits_quota_release_despite_dirty_failure() {
    common::boot_hosted_pmm();
    let (m, sb, disk) = mount_result(common::project_quota::disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let before = vfs::quota_getquota(&sb, qid).expect("quota before tmpfile");
    let root = m.state().lookup_inode_any(b"/").expect("lookup root");
    let tmp = root.tmpfile(0o600, &vfs::CreateCtx::root()).expect("tmpfile");
    let ino = tmp.ino() as u32;

    assert_eq!(vfs::quota_getquota(&sb, qid).expect("quota after tmpfile").dqb_curinodes,
        before.dqb_curinodes + 1);

    m.state().mount.fail_next_quota_mark_dirty_for_tests();
    drop(tmp);
    assert!(!inode_allocated(&m.state().mount, ino), "final iput freed the inode exactly once");
    assert_eq!(m.state().mount.read_sb_last_orphan().unwrap(), 0);

    assert_eq!(vfs::quota_getquota(&sb, qid).expect("quota after orphan release").dqb_curinodes,
        before.dqb_curinodes);
    check_media(&sb, &disk, "tmpfile-dirty-failure");
}

#[test]
fn completed_orphan_truncation_releases_space_before_failed_final_inode_free() {
    common::boot_hosted_pmm();
    for external in [false, true] {
        let (m, sb, disk) = mount_result(common::project_quota::disk()).expect("rw mount with hidden quota");
        let qid = Kqid::project(0);
        let before = vfs::quota_getquota(&sb, qid).unwrap();
        let root = m.state().lookup_inode_any(b"/").unwrap();
        let tmp = root.tmpfile(0o600, &vfs::CreateCtx::root()).unwrap();
        let ino = tmp.ino() as u32;
        tmp.write(0, &[0x6d]).unwrap();
        tmp.i_mapping().unwrap().writeback().unwrap();
        if external { tmp.setxattr("user.external", vec![0x57; 300], false, false).unwrap(); }
        let raw = m.state().mount.read_inode(ino).unwrap();
        assert!(raw.i_blocks > 0);
        assert!(vfs::quota_getquota(&sb, qid).unwrap().dqb_curspace > before.dqb_curspace);
        m.state().mount.fail_inode_write_for_tests(ino, if external { 2 } else { 1 });
        drop(tmp);
        assert!(inode_allocated(&m.state().mount, ino), "failed final iput leaves the inode allocated");
        assert_eq!(m.state().mount.read_sb_last_orphan().unwrap(), ino);
        assert_eq!(m.state().mount.read_inode(ino).unwrap().i_blocks, 0,
            "physical truncation completed before final inode publication failed");
        let partial = vfs::quota_getquota(&sb, qid).unwrap();
        assert_eq!(partial.dqb_curspace, before.dqb_curspace,
            "completed physical release owns its space quota delta despite later failure");
        assert_eq!(partial.dqb_curinodes, before.dqb_curinodes + 1);
        m.state().free_orphan_inode(ino).unwrap();
        m.state().orphan_remove(ino);
        assert!(!inode_allocated(&m.state().mount, ino));
        assert_eq!(m.state().mount.read_sb_last_orphan().unwrap(), 0);
        let after = vfs::quota_getquota(&sb, qid).unwrap();
        assert_eq!(after.dqb_curspace, before.dqb_curspace);
        assert_eq!(after.dqb_curinodes, before.dqb_curinodes);
        check_media(&sb, &disk, if external { "orphan-external" } else { "orphan-data" });
    }
}

#[test]
fn failed_external_detach_keeps_only_the_still_owned_block_quota() {
    common::boot_hosted_pmm();
    let (m, sb, disk) = mount_result(common::project_quota::disk()).unwrap();
    let qid = Kqid::project(0);
    let before = vfs::quota_getquota(&sb, qid).unwrap();
    let root = m.state().lookup_inode_any(b"/").unwrap();
    let tmp = root.tmpfile(0o600, &vfs::CreateCtx::root()).unwrap();
    let ino = tmp.ino() as u32;
    tmp.write(0, &[0x27]).unwrap();
    tmp.i_mapping().unwrap().writeback().unwrap();
    tmp.setxattr("user.external", vec![0x82; 300], false, false).unwrap();
    m.state().mount.fail_inode_write_for_tests(ino, 1);
    drop(tmp);
    assert!(inode_allocated(&m.state().mount, ino), "failed final iput leaves the inode allocated");
    assert_eq!(m.state().mount.read_sb_last_orphan().unwrap(), ino);
    let raw = m.state().mount.read_inode(ino).unwrap();
    assert_eq!(raw.i_blocks, u64::from(m.state().mount.sb.sectors_per_block()));
    let partial = vfs::quota_getquota(&sb, qid).unwrap();
    assert_eq!(partial.dqb_curspace, before.dqb_curspace + u64::from(m.state().mount.sb.block_size));
    assert_eq!(partial.dqb_curinodes, before.dqb_curinodes + 1);
    m.state().free_orphan_inode(ino).unwrap();
    m.state().orphan_remove(ino);
    assert!(!inode_allocated(&m.state().mount, ino));
    assert_eq!(m.state().mount.read_sb_last_orphan().unwrap(), 0);
    let after = vfs::quota_getquota(&sb, qid).unwrap();
    assert_eq!(after.dqb_curspace, before.dqb_curspace);
    assert_eq!(after.dqb_curinodes, before.dqb_curinodes);
    check_media(&sb, &disk, "external-detach-failure");
}
