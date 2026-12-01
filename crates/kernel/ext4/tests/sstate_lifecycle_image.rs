//! A journalled writable mount advertises recovery and preserves its saved validity state.

extern crate alloc;
use alloc::sync::Arc;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use vfs::fs::{FsFlags, FsType};

const IMAGE: &[u8] = include_bytes!("mini-j.img");
const SECTOR: u32 = 512;

// ext4 superblock: byte offset of the fields under test (from the 1024-byte SB
// which itself sits at byte 1024 on-disk).
const SB_BYTE: usize = 1024;
const OFF_MNT_COUNT: usize = 0x34;
const OFF_STATE: usize = 0x3A;
const EXT4_VALID_FS: u16 = 0x0001;

static NOW: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
fn now_provider() -> u64 { NOW.load(core::sync::atomic::Ordering::Relaxed) }
const T_MOUNT: u64 = 1_720_000_000 * 1_000_000_000;

fn shared_disk() -> Arc<dyn BlockDevice> {
    let cap = (IMAGE.len() as u64) / (SECTOR as u64);
    let disk: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
    let mut req = BlockRequest {
        op: BlockOp::Write, start_block: 0, len_blocks: cap as u32, buffer: IMAGE.to_vec(), ..Default::default() };
    disk.submit_sync(&mut req).expect("seed memdisk");
    disk
}

fn mount(disk: Arc<dyn BlockDevice>) -> Arc<vfs::SuperBlock> {
    let ty = FsType::new("ext4", ext4::EXT4_SUPER_MAGIC.into(), FsFlags::FS_REQUIRES_DEV,
        Box::new(|_, _, _, _, _, _| unreachable!()));
    ext4::rootfs::Ext4Mount::get_tree_bdev(ty, disk,
        vfs::new_encode_dev(vfs::mkdev(244, 117)).into(), "/dev/test".into(), "", 0).unwrap()
}

/// Read state, mount count and incompatible features directly from the medium.
fn read_sb(disk: &Arc<dyn BlockDevice>) -> (u16, u16, u32) {
    let mut req = BlockRequest {
        op: BlockOp::Read, start_block: 0, len_blocks: 4, buffer: alloc::vec![0u8; 2048], ..Default::default() };
    disk.submit_sync(&mut req).expect("read sb");
    let b = &req.buffer;
    let state = u16::from_le_bytes([b[SB_BYTE + OFF_STATE], b[SB_BYTE + OFF_STATE + 1]]);
    let mnt = u16::from_le_bytes([b[SB_BYTE + OFF_MNT_COUNT], b[SB_BYTE + OFF_MNT_COUNT + 1]]);
    let off = SB_BYTE + ext4::superblock::SB_OFF_FEATURE_INCOMPAT;
    (state, mnt, u32::from_le_bytes(b[off..off+4].try_into().unwrap()))
}

#[test]
fn mount_marks_dirty_unmount_marks_clean() {
    vfs::inode_times::set_realtime_provider(now_provider);
    NOW.store(T_MOUNT, core::sync::atomic::Ordering::Relaxed);

    let disk = shared_disk();
    let (state0, mnt0, inc0) = read_sb(&disk);
    assert_eq!(state0 & EXT4_VALID_FS, EXT4_VALID_FS, "image starts cleanly unmounted");

    assert_eq!(inc0 & ext4::superblock::INCOMPAT_RECOVER, 0);
    let sb = mount(disk.clone());
    let (state1, mnt1, inc1) = read_sb(&disk);
    assert_eq!(state1, state0, "journalled mounts preserve on-disk validity");
    assert_ne!(inc1 & ext4::superblock::INCOMPAT_RECOVER, 0);
    assert_eq!(mnt1, mnt0.wrapping_add(1), "mount count bumped");


    assert!(sb.deactivate_super());
    let (state2, mnt2, inc2) = read_sb(&disk);
    assert_eq!(state2 & EXT4_VALID_FS, EXT4_VALID_FS, "clean unmount restores VALID_FS");
    assert_eq!(inc2 & ext4::superblock::INCOMPAT_RECOVER, 0);
    assert_eq!(mnt2, mnt1, "unmount does not bump the mount count");
}
