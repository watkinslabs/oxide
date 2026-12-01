use super::*;

const MAX_TREE_GROWTH_STEPS: usize = 256;

/// Grow real sparse extents until the rightmost leaf is full at the required
/// depth. No on-disk header capacities or mappings are modified out of band.
pub(super) fn fill_rightmost_leaf(
    disk: &Arc<dyn BlockDevice>, m: &ext4::rootfs::Ext4Mount, ino: u32, depth: u16,
) -> u64 {
    fill_until(disk, m, ino, depth,
        |root, _, leaf| root.depth == depth && leaf.entries == leaf.max)
}

/// Grow the valid depth-one tree to the state immediately before root growth:
/// both the root index and its rightmost leaf have no free entry.
pub(super) fn fill_root_and_rightmost_leaf(
    disk: &Arc<dyn BlockDevice>, m: &ext4::rootfs::Ext4Mount, ino: u32,
) -> u64 {
    fill_until(disk, m, ino, 1, |root, _, leaf|
        root.depth == 1 && root.entries == root.max && leaf.entries == leaf.max)
}

/// Grow the valid depth-two tree until its rightmost index and leaf are full.
pub(super) fn fill_parent_and_rightmost_leaf(
    disk: &Arc<dyn BlockDevice>, m: &ext4::rootfs::Ext4Mount, ino: u32,
) -> u64 {
    fill_until(disk, m, ino, 2, |root, parent, leaf|
        root.depth == 2
            && parent.is_some_and(|parent| parent.entries == parent.max)
            && leaf.entries == leaf.max)
}

fn fill_until(
    disk: &Arc<dyn BlockDevice>, m: &ext4::rootfs::Ext4Mount, ino: u32,
    max_depth: u16,
    ready: impl Fn(ext4::ExtentHeader, Option<ext4::ExtentHeader>, ext4::ExtentHeader) -> bool,
) -> u64 {
    let bs = m.state().mount.sb.block_size;
    let mut next = 0u64;
    // A root holds four indexes. Each full-leaf insertion splits or promotes;
    // this bound covers both depth-one and depth-two setup without huge files.
    for _ in 0..MAX_TREE_GROWTH_STEPS {
        m.state().i_sb().unwrap().sync_fs(true).expect("checkpoint tree for inspection");
        let raw = m.state().mount.read_inode(ino).unwrap();
        let root = ext4::parse_extent_header(&raw.i_block).unwrap();
        assert!(root.depth <= max_depth, "overshot required tree depth");
        let mut node = raw.i_block.to_vec();
        let mut header = root;
        let mut parent = None;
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
            if header.depth == 1 { parent = Some(header); }
        }
        if ready(root, parent, header) { return next; }
        let count = if header.entries == header.max { 1 } else { header.max - header.entries };
        for _ in 0..count {
            m.state().mount.write_at(ino, next * u64::from(bs), &[0xA1]).expect("grow real sparse tree");
            next += 2;
        }
    }
    panic!("real extent tree did not reach the required full state");
}
