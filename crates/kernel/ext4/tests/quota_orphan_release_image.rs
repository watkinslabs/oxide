extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use vfs::fs::FileSystem;
use vfs::{Kqid, SuperBlock};

const IMAGE: &[u8] = include_bytes!("mini-j.img");
const SECTOR: u32 = 512;
const EXT4_SUPERBLOCK_OFFSET: usize = 1024;
const EXT4_RO_COMPAT_OFF: usize = EXT4_SUPERBLOCK_OFFSET + 0x64;
const EXT4_PRJ_QUOTA_INUM_OFF: usize = EXT4_SUPERBLOCK_OFFSET + ext4::superblock::SB_OFF_PRJ_QUOTA_INUM;
const EXT4_FEATURE_RO_COMPAT_QUOTA: u32 = 0x0100;
const EXT4_FEATURE_RO_COMPAT_PROJECT: u32 = ext4::superblock::RO_COMPAT_PROJECT;
const HELLO_INO: u32 = 12;
const PRJ_MAGIC: u32 = 0xd9c0_3f14;
const V2_VERSION_V1: u32 = 1;

fn shared_disk_from(image: Vec<u8>) -> Arc<dyn BlockDevice> {
    let cap = (image.len() as u64) / (SECTOR as u64);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest { op: BlockOp::Write, start_block: 0, len_blocks: cap as u32, buffer: image, ..Default::default() };
    disk.submit_sync(&mut req).expect("seed memdisk");
    disk
}

fn patch_u32(disk: &Arc<dyn BlockDevice>, offset: usize, value: u32) {
    let start_block = (offset / SECTOR as usize) as u64;
    let in_block = offset % SECTOR as usize;
    let mut buffer = vec![0u8; SECTOR as usize];
    let mut req = BlockRequest { op: BlockOp::Read, start_block, len_blocks: 1, buffer, ..Default::default() };
    disk.submit_sync(&mut req).expect("read fixture sector");
    buffer = req.buffer;
    buffer[in_block..in_block + 4].copy_from_slice(&value.to_le_bytes());
    let mut req = BlockRequest { op: BlockOp::Write, start_block, len_blocks: 1, buffer, ..Default::default() };
    disk.submit_sync(&mut req).expect("write fixture sector");
}

fn empty_project_quota_file() -> Vec<u8> {
    let mut q = vec![0u8; 2048];
    q[0..4].copy_from_slice(&PRJ_MAGIC.to_le_bytes());
    q[4..8].copy_from_slice(&V2_VERSION_V1.to_le_bytes());
    q[20..24].copy_from_slice(&2u32.to_le_bytes());
    q
}

fn seeded_quota_disk() -> Arc<dyn BlockDevice> {
    let disk = shared_disk_from(IMAGE.to_vec());
    let m = ext4::rootfs::Ext4Mount::open(disk.clone()).expect("seed Ext4Mount::open");
    m.state().mount.write_at(HELLO_INO, 0, &empty_project_quota_file()).expect("seed quota file");
    drop(m);
    patch_u32(&disk, EXT4_RO_COMPAT_OFF, EXT4_FEATURE_RO_COMPAT_QUOTA | EXT4_FEATURE_RO_COMPAT_PROJECT);
    patch_u32(&disk, EXT4_PRJ_QUOTA_INUM_OFF, HELLO_INO);
    disk
}

fn mount_result(disk: Arc<dyn BlockDevice>) -> vfs::KResult<(Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>)> {
    let m = ext4::rootfs::Ext4Mount::open(disk).expect("Ext4Mount::open");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb_result(fs, root, 0xE471_F1B0, String::from("ext4"))?;
    Ok((m, sb))
}

fn inode_allocated(m: &ext4::Mount, ino: u32) -> bool {
    let group = (ino - 1) / m.sb.inodes_per_group;
    let index = (ino - 1) % m.sb.inodes_per_group;
    let descriptor = m.group_desc(group).unwrap();
    let bitmap = m.read_meta_byte_range(descriptor.inode_bitmap * u64::from(m.sb.block_size), m.sb.block_size as usize).unwrap();
    bitmap[index as usize / 8] & (1 << (index % 8)) != 0
}

#[test]
fn tmpfile_orphan_free_retries_project_inode_quota_release_dirty_failure() {
    common::boot_hosted_pmm();
    let (m, sb) = mount_result(seeded_quota_disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let root = m.state().lookup_inode_any(b"/").expect("lookup root");
    let tmp = root.tmpfile(0o600, &vfs::CreateCtx::root()).expect("tmpfile");
    let ino = tmp.ino() as u32;

    assert_eq!(vfs::quota_getquota(&sb, qid).expect("quota after tmpfile").dqb_curinodes, 1);

    m.state().mount.fail_next_quota_mark_dirty_for_tests();
    drop(tmp);
    assert!(!inode_allocated(&m.state().mount, ino), "final iput freed the inode exactly once");
    assert_eq!(m.state().mount.read_sb_last_orphan().unwrap(), 0);

    assert_eq!(vfs::quota_getquota(&sb, qid).expect("quota after orphan retry").dqb_curinodes, 0);
}

#[test]
fn completed_orphan_truncation_releases_space_before_failed_final_inode_free() {
    common::boot_hosted_pmm();
    for external in [false, true] {
        let (m, sb) = mount_result(seeded_quota_disk()).expect("rw mount with hidden quota");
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
    }
}

#[test]
fn failed_external_detach_keeps_only_the_still_owned_block_quota() {
    common::boot_hosted_pmm();
    let (m, sb) = mount_result(seeded_quota_disk()).unwrap();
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
}
