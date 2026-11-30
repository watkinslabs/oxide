use std::sync::Arc;
use block::{BlockDevice, BlockOp, BlockRequest};

const SECTOR: u32 = 512;

fn read_fs_block(disk: &Arc<dyn BlockDevice>, fs_lba: u64, fs_bs: u32) -> Vec<u8> {
    let sectors = fs_bs / SECTOR;
    let mut req = BlockRequest {
        op: BlockOp::Read, start_block: fs_lba * sectors as u64,
        len_blocks: sectors, buffer: vec![0u8; fs_bs as usize], ..Default::default() };
    disk.submit_sync(&mut req).expect("read fs block");
    req.buffer
}

fn write_fs_block(disk: &Arc<dyn BlockDevice>, fs_lba: u64, fs_bs: u32, buffer: Vec<u8>) {
    let sectors = fs_bs / SECTOR;
    let mut req = BlockRequest { op: BlockOp::Write, start_block: fs_lba * sectors as u64, len_blocks: sectors, buffer, ..Default::default() };
    disk.submit_sync(&mut req).expect("write fs block");
}

fn extent_entries(buf: &[u8]) -> u16 { u16::from_le_bytes([buf[2], buf[3]]) }
fn extent_depth(buf: &[u8]) -> u16 { u16::from_le_bytes([buf[6], buf[7]]) }

fn idx_lba(buf: &[u8], idx: usize) -> u64 {
    let off = 12 + idx * 12;
    let lo = u32::from_le_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]);
    let hi = u16::from_le_bytes([buf[off + 8], buf[off + 9]]);
    ((hi as u64) << 32) | lo as u64
}

fn pin_external_maxes(disk: &Arc<dyn BlockDevice>, sb: &ext4::Superblock,
                      ino: u32, gen: u32, fs_lba: u64, fs_bs: u32) {
    let mut buf = read_fs_block(disk, fs_lba, fs_bs);
    let entries = extent_entries(&buf);
    let depth = extent_depth(&buf);
    buf[4..6].copy_from_slice(&entries.to_le_bytes());
    ext4::csum::stamp_extent_block_csum(sb, ino, gen, &mut buf);
    write_fs_block(disk, fs_lba, fs_bs, buf.clone());
    if depth > 0 {
        for i in 0..entries as usize { pin_external_maxes(disk, sb, ino, gen, idx_lba(&buf, i), fs_bs); }
    }
}

pub fn pin_tree_maxes(disk: &Arc<dyn BlockDevice>, m: &ext4::rootfs::Ext4Mount, ino: u32, raw: &ext4::Inode) {
    let i_block = &raw.i_block;
    if extent_depth(i_block) == 0 { return; }
    // The fixture edits device blocks outside the mount. Checkpoint the tree
    // first, then invalidate its cached images after rewriting the headers.
    m.state().i_sb().unwrap().sync_fs(true).expect("checkpoint tree before fixture edit");
    let sb = &m.state().mount.sb;
    for i in 0..extent_entries(i_block) as usize {
        pin_external_maxes(disk, sb, ino, raw.generation, idx_lba(i_block, i), sb.block_size);
    }
    m.state().mount.drop_metadata_cache_for_tests();
}
