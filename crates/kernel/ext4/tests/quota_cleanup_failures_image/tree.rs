use super::*;

/// Grow real sparse extents until the rightmost leaf is full at the required
/// depth. No on-disk header capacities or mappings are modified out of band.
pub(super) fn fill_rightmost_leaf(
    disk: &Arc<dyn BlockDevice>, m: &ext4::rootfs::Ext4Mount, ino: u32, depth: u16,
) -> u64 {
    let bs = m.state().mount.sb.block_size;
    let mut next = 0u64;
    // A root holds four indexes. Each full-leaf insertion splits or promotes;
    // this bound covers both depth-one and depth-two setup without huge files.
    for _ in 0..32 {
        m.state().i_sb().unwrap().sync_fs(true).expect("checkpoint tree for inspection");
        let raw = m.state().mount.read_inode(ino).unwrap();
        let root = ext4::parse_extent_header(&raw.i_block).unwrap();
        assert!(root.depth <= depth, "overshot required tree depth");
        let mut node = raw.i_block.to_vec();
        let mut header = root;
        while header.depth != 0 {
            let off = 12 + (usize::from(header.entries) - 1) * 12;
            let lo = u32::from_le_bytes(node[off + 4..off + 8].try_into().unwrap());
            let hi = u16::from_le_bytes(node[off + 8..off + 10].try_into().unwrap());
            let block = (u64::from(hi) << 32) | u64::from(lo);
            let mut request = BlockRequest { op: BlockOp::Read,
                start_block: block * u64::from(bs / SECTOR), len_blocks: bs / SECTOR,
                buffer: vec![0; bs as usize], ..Default::default() };
            disk.submit_sync(&mut request).unwrap();
            node = request.buffer;
            header = ext4::inode::parse_extent_header_slice(&node).unwrap();
        }
        if root.depth == depth && header.entries == header.max { return next; }
        let count = if header.entries == header.max { 1 } else { header.max - header.entries };
        for _ in 0..count {
            m.state().mount.write_at(ino, next * u64::from(bs), &[0xA1]).expect("grow real sparse tree");
            next += 2;
        }
    }
    panic!("real extent tree did not reach a full leaf at required depth");
}
