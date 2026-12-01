use alloc::vec::Vec;
use crate::{inode::{self, Extent, ExtentIdx, I_BLOCK_LEN}, jbd2::StagedBlock, Mount, MountError};
use crate::balloc::reserve::ReserveFlags;
use super::plan::{Change, header};

pub(super) struct TreeEdit<'a> {
    pub(super) mount: &'a Mount,
    pub(super) ino: u32,
    generation: u32,
    pub(super) writes: Vec<StagedBlock>,
    pub(super) freed: Vec<u64>,
    data_freed: Vec<u64>,
    pub(super) fresh: Vec<u64>,
    pub(super) conversion_fallback: Option<(MountError, u64)>,
    pub(super) zeroes: Vec<crate::extent_rw::convert::ZeroRange>,
}

enum Entries { Leaf(Vec<Extent>), Index(Vec<ExtentIdx>) }

impl Entries {
    fn len(&self) -> usize { match self { Self::Leaf(entries) => entries.len(), Self::Index(entries) => entries.len() } }
    fn first(&self) -> Result<u32, MountError> {
        match self {
            Self::Leaf(entries) => entries.first().map(|entry| entry.block),
            Self::Index(entries) => entries.first().map(|entry| entry.block),
        }.ok_or(MountError::CorruptExtentTree)
    }
    fn write(&self, bytes: &mut [u8], h: inode::ExtentHeader) {
        match self {
            Self::Leaf(entries) => Mount::write_slice_extents(bytes, h, entries),
            Self::Index(entries) => Mount::write_slice_indices(bytes, h, entries),
        }
    }
}

impl<'a> TreeEdit<'a> {
    pub(super) fn new(mount: &'a Mount, ino: u32, generation: u32) -> Self {
        Self { mount, ino, generation, writes: Vec::new(), freed: Vec::new(),
            data_freed: Vec::new(), fresh: Vec::new(), conversion_fallback: None,
            zeroes: Vec::new() }
    }

    fn read(&self, block: u64, depth: u16) -> Result<Vec<u8>, MountError> {
        if let Some(staged) = self.writes.iter().find(|entry| entry.target_lba == block) { return Ok(staged.data.clone()); }
        read_extent_node(self.mount, self.ino, self.generation, block, depth)
    }

    fn allocate(&mut self) -> Result<u64, MountError> {
        let block = self.mount.alloc_block_flags(0, ReserveFlags::METADATA_NOFAIL)?;
        self.fresh.push(block);
        Ok(block)
    }

    fn stage(&mut self, block: u64, bytes: Vec<u8>) {
        if let Some(entry) = self.writes.iter_mut().find(|entry| entry.target_lba == block) { entry.data = bytes; }
        else { self.writes.push(StagedBlock { target_lba: block, data: bytes }); }
    }

    fn retire(&mut self, block: u64) {
        self.writes.retain(|entry| entry.target_lba != block);
        self.freed.push(block);
    }

    fn indexes(&mut self, bytes: &[u8], h: inode::ExtentHeader, change: Change<'_>)
        -> Result<Vec<ExtentIdx>, MountError>
    {
        let mut out = Vec::with_capacity(h.entries as usize + 1);
        for index in 0..h.entries {
            let old = inode::parse_extent_idx_slice(bytes, &h, index).ok_or(MountError::CorruptExtentTree)?;
            let end = if index + 1 < h.entries {
                u64::from(inode::parse_extent_idx_slice(bytes, &h, index + 1).ok_or(MountError::CorruptExtentTree)?.block)
            } else { 1u64 << 32 };
            if end <= u64::from(old.block) { return Err(MountError::CorruptExtentTree); }
            if change.overlaps(u64::from(old.block), end) { out.extend(self.node(old.leaf_lba(), h.depth - 1, change)?); }
            else { out.push(old); }
        }
        Ok(out)
    }

    fn entries(&mut self, bytes: &[u8], h: inode::ExtentHeader, change: Change<'_>) -> Result<Entries, MountError> {
        if h.depth != 0 { return Ok(Entries::Index(self.indexes(bytes, h, change)?)); }
        let mut old = Vec::with_capacity(h.entries as usize);
        for index in 0..h.entries {
            old.push(inode::parse_inline_extent_slice(bytes, &h, index).ok_or(MountError::CorruptExtentTree)?);
        }
        validate_extent_records(self.mount, old.iter().copied().map(Ok))?;
        let result = change.leaf(&old, &mut self.data_freed)?;
        if let Some((error, eof)) = self.conversion_fallback {
            let mut retained = bytes.to_vec();
            self.mount.plan_unsplit_leaf(&mut retained, &result, eof, error, &mut self.zeroes)?;
            let entries = (0..h.entries).map(|index|
                inode::parse_inline_extent_slice(&retained, &h, index).ok_or(MountError::CorruptExtentTree))
                .collect::<Result<Vec<_>, _>>()?;
            return Ok(Entries::Leaf(entries));
        }
        Ok(Entries::Leaf(result))
    }

    fn node(&mut self, block: u64, depth: u16, change: Change<'_>) -> Result<Vec<ExtentIdx>, MountError> {
        let old = self.read(block, depth)?;
        let h = inode::parse_extent_header_slice(&old)?;
        let entries = self.entries(&old, h, change)?;
        if entries.len() == 0 { self.retire(block); return Ok(Vec::new()); }
        if entries.len() <= h.max as usize {
            let first = entries.first()?;
            let mut bytes = alloc::vec![0; old.len()];
            entries.write(&mut bytes, h);
            if bytes[..12 + entries.len() * 12] != old[..12 + entries.len() * 12] { self.stage(block, bytes); }
            return Ok(alloc::vec![Mount::idx_for_lba(first, block)]);
        }
        let right = self.allocate()?;
        let split = entries.len() / 2;
        let (left_entries, right_entries) = match entries {
            Entries::Leaf(entries) => (Entries::Leaf(entries[..split].to_vec()), Entries::Leaf(entries[split..].to_vec())),
            Entries::Index(entries) => (Entries::Index(entries[..split].to_vec()), Entries::Index(entries[split..].to_vec())),
        };
        let mut left = alloc::vec![0; old.len()];
        let mut tail = alloc::vec![0; old.len()];
        left_entries.write(&mut left, h);
        right_entries.write(&mut tail, h);
        let result = alloc::vec![Mount::idx_for_lba(left_entries.first()?, block), Mount::idx_for_lba(right_entries.first()?, right)];
        self.stage(block, left);
        self.stage(right, tail);
        Ok(result)
    }

    pub(super) fn apply(&mut self, root: &[u8; I_BLOCK_LEN], change: Change<'_>) -> Result<[u8; I_BLOCK_LEN], MountError> {
        let h = inode::parse_extent_header(root)?;
        if h.depth > inode::EXT4_MAX_EXTENT_DEPTH || h.max > 4 { return Err(MountError::CorruptExtentTree); }
        let entries = self.entries(root, h, change)?;
        let mut out = [0; I_BLOCK_LEN];
        if entries.len() == 0 { inode::write_extent_header(&mut out, &header(0, 4)); return Ok(out); }
        if entries.len() <= 4 { entries.write(&mut out, inode::ExtentHeader { max: 4, ..h }); }
        else {
            if h.depth == inode::EXT4_MAX_EXTENT_DEPTH { return Err(MountError::ExtentTreeFull); }
            let child = self.allocate()?;
            let mut bytes = alloc::vec![0; self.mount.sb.block_size as usize];
            let capacity = crate::csum::extent_block_max(&self.mount.sb, bytes.len());
            entries.write(&mut bytes, header(h.depth, capacity));
            let first = entries.first()?;
            self.stage(child, bytes);
            Mount::write_inline_indices(&mut out, header(h.depth + 1, 4), &[Mount::idx_for_lba(first, child)]);
        }
        loop {
            let h = inode::parse_extent_header(&out)?;
            if h.depth == 0 || h.entries != 1 { break; }
            let child = inode::parse_extent_idx(&out, &h, 0).ok_or(MountError::CorruptExtentTree)?.leaf_lba();
            let bytes = self.read(child, h.depth - 1)?;
            let c = inode::parse_extent_header_slice(&bytes)?;
            if c.entries > 4 { break; }
            out.fill(0);
            out[..12 + c.entries as usize * 12].copy_from_slice(&bytes[..12 + c.entries as usize * 12]);
            let mut shrunk = c; shrunk.max = 4;
            inode::write_extent_header(&mut out, &shrunk);
            self.retire(child);
        }
        Ok(out)
    }

    /// Full-map replacement is used by replay serializers, while
    /// range edits retain existing untouched paths through apply().
    pub(super) fn replace(&mut self, extents: &[Extent]) -> Result<[u8; I_BLOCK_LEN], MountError> {
        validate_extent_records(self.mount, extents.iter().copied().map(Ok))?;
        let mut root = [0; I_BLOCK_LEN];
        if extents.len() <= 4 {
            Mount::write_inline_extents(&mut root, header(0, 4), extents);
            return Ok(root);
        }
        let bs = self.mount.sb.block_size as usize;
        let capacity = crate::csum::extent_block_max(&self.mount.sb, bs);
        let mut indexes = Vec::with_capacity(extents.len().div_ceil(capacity as usize));
        for leaf in extents.chunks(capacity as usize) {
            let block = self.allocate()?;
            let mut bytes = alloc::vec![0; bs];
            Mount::write_slice_extents(&mut bytes, header(0, capacity), leaf);
            self.stage(block, bytes);
            indexes.push(Mount::idx_for_lba(leaf[0].block, block));
        }
        let mut depth = 1;
        while indexes.len() > 4 {
            if depth >= inode::EXT4_MAX_EXTENT_DEPTH { return Err(MountError::ExtentTreeFull); }
            let mut next = Vec::with_capacity(indexes.len().div_ceil(capacity as usize));
            for children in indexes.chunks(capacity as usize) {
                let block = self.allocate()?;
                let mut bytes = alloc::vec![0; bs];
                Mount::write_slice_indices(&mut bytes, header(depth, capacity), children);
                self.stage(block, bytes);
                next.push(Mount::idx_for_lba(children[0].block, block));
            }
            indexes = next;
            depth += 1;
        }
        Mount::write_inline_indices(&mut root, header(depth, 4), &indexes);
        Ok(root)
    }

    pub(super) fn prepare(&mut self) -> Result<(), MountError> {
        for entry in &mut self.writes {
            self.mount.prepare_extent_block(self.ino, self.generation, &mut entry.data)?;
        }
        Ok(())
    }

    /// Convert detached data blocks to the allocation clusters that have no
    /// retained mapping in this inode. Extent-tree metadata remains in
    /// `freed` and is handled by its own allocation owner. # C: O(extents + detached blocks)
    pub(super) fn finish_data_frees(&mut self, change: Change<'_>) -> Result<u64, MountError> {
        if self.data_freed.is_empty() { return Ok(0); }
        if !self.mount.sb.has_bigalloc() {
            let sectors = u64::try_from(self.data_freed.len()).ok()
                .and_then(|blocks| blocks.checked_mul(u64::from(self.mount.sb.sectors_per_block())))
                .ok_or(MountError::BadBlock)?;
            self.freed.append(&mut self.data_freed);
            return Ok(sectors);
        }
        let Change::Punch { first, end } = change else { return Err(MountError::BadBlock); };
        let inode = self.mount.read_inode(self.ino)?;
        let extents = self.mount.collect_inode_phys_extents(&inode)?;
        let detached = core::mem::take(&mut self.data_freed);
        let released = super::clusters::releasable_cluster_blocks(
            &self.mount.sb, &extents, first..end, &detached)?;
        let clusters = super::clusters::physical_cluster_count(&self.mount.sb, &released)?;
        self.freed.extend(released);
        clusters.checked_mul(self.mount.sb.sectors_per_cluster()).ok_or(MountError::BadBlock)
    }

    pub(super) fn abort(self) -> Result<(), MountError> {
        if self.fresh.is_empty() { Ok(()) } else { self.mount.free_blocks_with_metadata(&self.fresh, &[]) }
    }
}

pub(super) fn read_extent_node(mount: &Mount, ino: u32, generation: u32, block: u64, depth: u16)
    -> Result<Vec<u8>, MountError>
{
    if depth >= inode::EXT4_MAX_EXTENT_DEPTH { return Err(MountError::CorruptExtentTree); }
    let bytes = mount.read_metadata_block(block)?;
    if !crate::csum::verify_extent_block_csum(&mount.sb, ino, generation, &bytes) { return Err(MountError::BadChecksum); }
    let h = inode::parse_extent_header_slice(&bytes)?;
    let capacity = crate::csum::extent_block_max(&mount.sb, bytes.len());
    if h.depth != depth || h.entries == 0 || h.max > capacity { return Err(MountError::CorruptExtentTree); }
    Ok(bytes)
}

/// Validate one leaf's ordering/physical bounds and count its allocated blocks.
/// # C: O(records)
pub(super) fn validate_extent_records(mount: &Mount, entries: impl Iterator<Item = Result<Extent, MountError>>)
    -> Result<u64, MountError>
{
    let mut end = 0;
    let mut blocks = 0u64;
    for entry in entries {
        let entry = entry?;
        if entry.real_len() == 0 || u64::from(entry.block) < end { return Err(MountError::CorruptExtentTree); }
        end = u64::from(entry.block) + u64::from(entry.real_len());
        if end > 1u64 << 32 { return Err(MountError::CorruptExtentTree); }
        mount.check_inode_blocks(entry.start_lba(), u64::from(entry.real_len()))?;
        blocks = blocks.checked_add(u64::from(entry.real_len())).ok_or(MountError::BadBlock)?;
    }
    Ok(blocks)
}
