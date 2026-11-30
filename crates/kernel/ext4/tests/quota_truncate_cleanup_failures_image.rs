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
    let sb = common::realize_sb_result(fs, root, 0xE471_F1A8, String::from("ext4"))?;
    Ok((m, sb))
}

#[test]
fn truncate_free_failure_preserves_quota_and_tree() {
    common::boot_hosted_pmm();
    let (m, sb) = mount_result(seeded_quota_disk()).expect("rw mount with hidden quota");
    let qid = Kqid::project(0);
    let inode = m.state().create_at(b"/truncate-free-fail-tree.txt", 0o644).expect("create file");
    let ino = inode.ino() as u32;
    let bs = m.state().mount.sb.block_size as u64;

    m.state().mount.write_at(ino, 0, &vec![0xA9; (bs * 5) as usize]).expect("seed file data");
    let before_raw = m.state().mount.read_inode(ino).expect("raw before");
    let before_map = m.state().mount.extent_map(ino).expect("extent map before");
    let before_q = vfs::quota_getquota(&sb, qid).expect("quota before");

    m.state().mount.fail_next_free_block_for_tests();
    let err = m.state().mount.truncate_inode(ino, bs).expect_err("injected block-free failure");

    assert_eq!(err, ext4::MountError::BlockIo);
    let after_raw = m.state().mount.read_inode(ino).expect("raw after");
    assert_eq!(after_raw.i_blocks, before_raw.i_blocks);
    assert_eq!(after_raw.size, before_raw.size);
    assert_eq!(vfs::quota_getquota(&sb, qid).expect("quota after").dqb_curspace, before_q.dqb_curspace);
    assert_eq!(m.state().mount.extent_map(ino).expect("extent map after"), before_map);
}

#[test]
fn conversion_zeroes_only_requested_blocks_at_metadata_quota_limit() {
    common::boot_hosted_pmm();
    let (fs, sb) = mount_result(seeded_quota_disk()).unwrap();
    let mount = &fs.state().mount;
    let ino = fs.state().create_at(b"/quota-split", 0o644).unwrap().ino() as u32;
    let bs = u64::from(mount.sb.block_size);
    for (start, len) in [(0,1), (2,1), (4,1), (10,3)] {
        mount.write_at(ino, start * bs, &vec![b'X'; (len * bs) as usize]).unwrap();
    }
    let before = mount.extent_map(ino).unwrap();
    assert_eq!(before.len(), 4);
    let qid = Kqid::project(0);
    let quota = vfs::quota_getquota(&sb, qid).unwrap();
    vfs::quota_setquota(&sb, qid, vfs::MemDqblk {
        dqb_bhardlimit: quota.dqb_curspace, dqb_curspace: quota.dqb_curspace,
        dqb_curinodes: quota.dqb_curinodes, ..vfs::MemDqblk::new()
    }).unwrap();
    vfs::quota_enable_limits(&sb, vfs::QuotaType::Project).unwrap();
    // A new allocation is refused, whereas an in-place conversion still fits.
    assert_eq!(mount.write_at(ino, 23 * bs, &[0x63]), Err(ext4::MountError::Quota(vfs::VfsError::Edquot)));
    let free = mount.state_free_blocks();
    mount.zero_range_inode(ino, 11 * bs, bs, true, false).unwrap();
    assert_eq!(mount.extent_map(ino).unwrap(), before);
    assert_eq!(mount.state_free_blocks(), free);
    assert_eq!(vfs::quota_getquota(&sb, qid).unwrap().dqb_curspace, quota.dqb_curspace);
    let raw = mount.read_inode(ino).unwrap();
    for lb in [0, 2, 4, 10, 11, 12] {
        let bytes = mount.read_file_block(&raw, lb).unwrap();
        assert!(bytes.iter().all(|&b| b == if lb == 11 { 0 } else { b'X' }), "block {lb}");
    }
}
