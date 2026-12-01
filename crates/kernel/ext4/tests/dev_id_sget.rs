//! superblock-D6: ext4 reports its backing-device `dev_t` via
//! `FileSystem::superblock_mode`, so the mount engine `sget`-shares ONE `SuperBlock`
//! across two mounts of the same device (the real `major:minor` as `s_dev`).
//! The serial-bound rootfs (no resolvable dev_t) selects `Nodev` -> a
//! fresh per-mount anon SB, never a mis-keyed share.

extern crate alloc;
mod common;
use alloc::string::String;
use alloc::sync::Arc;

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;
use vfs::fs::FileSystem;

const MINI: &[u8] = include_bytes!("mini.img");
const BLOCK_SIZE: u32 = 512;

fn disk() -> Arc<dyn BlockDevice> {
    let cap = (MINI.len() as u64) / (BLOCK_SIZE as u64);
    let d: Arc<MemDisk<TaskList>> = MemDisk::new(BLOCK_SIZE, cap);
    let mut req = BlockRequest { op: BlockOp::Write, start_block: 0, len_blocks: cap as u32, buffer: MINI.to_vec(), ..Default::default() };
    d.submit_sync(&mut req).expect("memdisk write");
    d
}

/// `open_with_dev(_, Some)` reports the stored dev_t; plain `open` (the
/// serial-bound rootfs gap) reports `None`.
#[test]
fn superblock_mode_decodes_the_device_node_number() {
    let with: Arc<dyn FileSystem> =
        ext4::rootfs::Ext4Mount::open_with_dev(disk(), Some(0x0000_fe00)).expect("open_with_dev");
    assert_eq!(with.superblock_mode(), vfs::fs::SuperblockMode::BlockDevice(u64::from(vfs::mkdev(254, 0))), "ext4 reports its kernel dev_t");
    let none: Arc<dyn FileSystem> = ext4::rootfs::Ext4Mount::open(disk()).expect("open");
    assert_eq!(none.superblock_mode(), vfs::fs::SuperblockMode::Nodev, "no resolvable dev_t -> fresh anon SB");
}

#[test]
fn registered_device_mode_publishes_ext4_sysfs_name() {
    let name = "vdb738sysfs";
    let idx = block::registry::register(name, disk());
    assert!(idx != 0, "registered block disk");
    let dev_t = block::registry::dev_t_of(name, idx).unwrap() as u64;
    let fs: Arc<dyn FileSystem> =
        ext4::rootfs::Ext4Mount::open_with_dev(disk(), Some(dev_t)).expect("open_with_dev");
    assert_eq!(fs.sysfs_name(), Some(String::from(name)));
    let dev = match fs.superblock_mode() {
        vfs::fs::SuperblockMode::BlockDevice(dev) => dev,
        other => panic!("expected block device mode, got {other:?}"),
    };
    let sb = common::realize_sb(fs.clone(), fs.root(), dev, String::from("/dev/vdb738sysfs"));
    assert_eq!(sb.s_sysfs_name(), name);
    assert_ne!(sb.s_id, name, "sysfs name is not derived from s_id");
}

/// Two ext4 mounts of the SAME dev_t share ONE `SuperBlock` via `sget` — exactly
/// what the mount engine does for a `BlockDevice` backend.
#[test]
fn same_dev_two_mounts_share_superblock_via_sget() {
    let dev_t = u64::from(block::registry::encode_dev(259, 0x345));
    let kdev = u64::from(vfs::mkdev(259, 0x345));
    let a: Arc<dyn FileSystem> =
        ext4::rootfs::Ext4Mount::open_with_dev(disk(), Some(dev_t)).expect("a");
    let b: Arc<dyn FileSystem> =
        ext4::rootfs::Ext4Mount::open_with_dev(disk(), Some(dev_t)).expect("b");
    let sa = common::realize_sb_result(a, None, kdev, String::from("ext4")).unwrap();
    let sb = common::realize_sb_result(b, None, kdev, String::from("ext4")).unwrap();
    assert!(Arc::ptr_eq(&sa, &sb), "same device shares one superblock");
    assert_eq!(sa.s_dev, kdev);
    assert_eq!(sa.device_number(), (259, 0x345));
    let root = sa.s_root().unwrap().inode().unwrap();
    let attr = vfs::vfs_getattr(&sa.s_root().unwrap(), &root, &vfs::idmap::IDENTITY).unwrap();
    assert_eq!((attr.dev.major(), attr.dev.minor()), sa.device_number());
    assert_eq!(u64::from(attr.dev.raw()), dev_t);
    assert!(sa.s_active() >= 2, "each sget reference holds one s_active");
}
