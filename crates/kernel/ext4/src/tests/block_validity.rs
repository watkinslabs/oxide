//! Functional mapping of Linux fs/ext4/block_validity-test.c,
//! test_sb_block_valid_bounds. Its fixture has no system-zone tree.

use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
use sync::TaskList;

use crate::{Mount, Superblock};
use crate::superblock::INCOMPAT_64BIT;

const IMAGE: &[u8] = include_bytes!("../../tests/mini.img");
const HIGH: u64 = 1 << 33;

#[test]
fn test_sb_block_valid_bounds() {
    let sectors = IMAGE.len() / 512;
    let disk = MemDisk::<TaskList>::new(512, sectors as u64);
    disk.submit_sync(&mut BlockRequest { op: BlockOp::Write, start_block: 0,
        len_blocks: sectors as u32, buffer: IMAGE.to_vec(), ..Default::default() }).unwrap();
    let mut mount = Mount::open(disk).unwrap();
    mount.system_zones.clear();

    // (first data block, total blocks, 64-bit feature, first block, count, valid).
    // Use the filesystem parser to interpret the high count word, as a real
    // 32-bit-feature filesystem ignores it even when the disk field is set.
    let cases = [
        (1, 4097, true, 0, 1, false),
        (1, 4097, true, 1, 1, false),
        (1, 4097, true, 2, 1, true),
        (0, 4096, true, 0, 1, false),
        (0, 4096, true, 1, 1, true),
        (1, 4097, true, 4096, 1, true),
        (1, 4097, true, 4093, 4, true),
        (1, 4097, true, 4093, 5, false),
        (1, 4097, true, 4097, 1, false),
        (1, 4097, true, u64::MAX - 3, 10, false),
        (1, 4097, true, u64::MAX, 1, false),
        (0, HIGH + 64, true, HIGH + 60, 4, true),
        (0, HIGH + 4096, false, HIGH + 10, 1, false),
    ];
    for (first, total, wide, start, count, valid) in cases {
        let mut bytes = IMAGE[1024..2048].to_vec();
        bytes[0x04..0x08].copy_from_slice(&(total as u32).to_le_bytes());
        bytes[0x150..0x154].copy_from_slice(&((total >> 32) as u32).to_le_bytes());
        bytes[0x14..0x18].copy_from_slice(&u32::to_le_bytes(first));
        bytes[0x18..0x1c].copy_from_slice(&u32::to_le_bytes(if first == 0 { 2 } else { 0 }));
        bytes[0x1c..0x20].copy_from_slice(&u32::to_le_bytes(if first == 0 { 2 } else { 0 }));
        let features = u32::from_le_bytes(bytes[0x60..0x64].try_into().unwrap());
        let features = if wide { features | INCOMPAT_64BIT } else { features & !INCOMPAT_64BIT };
        bytes[0x60..0x64].copy_from_slice(&features.to_le_bytes());
        mount.sb = Superblock::parse(&bytes).unwrap();
        assert_eq!(mount.check_inode_blocks(start, count).is_ok(), valid,
            "first_data={first} total={total} 64bit={wide} start={start} count={count}");
    }
}
