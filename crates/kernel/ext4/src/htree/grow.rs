use super::{Inode, Mount, MountError};

impl Mount {
    /// # C: O(1)
    pub(crate) fn max_dx_levels(&self) -> usize {
        if self.live_feature_incompat() & crate::superblock::INCOMPAT_LARGEDIR != 0 { 2 } else { 1 }
    }

    /// Starting at the full index immediately above a leaf, split the
    /// highest full ancestor whose parent has room. Re-descent continues
    /// the pending insertion after this individually valid capacity change.
    pub(super) fn htree_grow(&self, dir: &Inode, frames: &[u32]) -> Result<(), MountError> {
        for pair in frames.windows(2).rev() {
            let (parent, child) = (pair[0], pair[1]);
            let offset = if parent == 0 { 0x20 } else { 8 };
            let parent_lba = self.resolve_pblock(dir, parent)?;
            let child_lba = self.resolve_pblock(dir, child)?;
            if parent_lba == child_lba { return Err(MountError::BadBlock); }
            let mut ordered = [parent_lba, child_lba];
            ordered.sort_unstable();
            let _guards = self.metadata_write_guards_for_lbas(&ordered);
            let mut parent = self.read_metadata_block(parent_lba)?;
            if !self.dx_block_valid(&parent, offset) { return Err(MountError::BadBlock); }
            let count = usize::from(u16::from_le_bytes(parent[offset + 2..offset + 4].try_into().unwrap()));
            let limit = usize::from(u16::from_le_bytes(parent[offset..offset + 2].try_into().unwrap()));
            if count == limit { continue; }

            let bs = self.sb.block_size as usize;
            let mut old = self.read_metadata_block(child_lba)?;
            if !self.dx_block_valid(&old, 8) { return Err(MountError::BadBlock); }
            let before = usize::from(u16::from_le_bytes(old[10..12].try_into().unwrap()));
            let split = before / 2;
            if split == 0 { return Err(MountError::BadBlock); }
            let boundary = 8 + split * 8;
            let sibling_hash: [u8; 4] = old[boundary..boundary + 4].try_into().unwrap();
            let mut sibling = alloc::vec![0; bs];
            sibling[4..6].copy_from_slice(&(bs as u16).to_le_bytes());
            sibling[8..8 + (before - split) * 8].copy_from_slice(&old[boundary..8 + before * 8]);
            sibling[8..10].copy_from_slice(&old[8..10]);
            sibling[10..12].copy_from_slice(&((before - split) as u16).to_le_bytes());
            old[10..12].copy_from_slice(&(split as u16).to_le_bytes());

            // Insert immediately after the matching child pointer, including
            // when adjacent entries share a collision hash.
            let slot = (0..count).find(|slot| {
                let pos = offset + slot * 8 + 4;
                u32::from_le_bytes(parent[pos..pos + 4].try_into().unwrap()) & 0x0fff_ffff == child
            }).ok_or(MountError::BadBlock)?;
            let pos = offset + (slot + 1) * 8;
            parent.copy_within(pos..offset + count * 8, pos + 8);
            let logical = u32::try_from(dir.size.div_ceil(bs as u64)).map_err(|_| MountError::BadBlock)?;
            parent[pos..pos + 4].copy_from_slice(&sibling_hash);
            parent[pos + 4..pos + 8].copy_from_slice(&logical.to_le_bytes());
            parent[offset + 2..offset + 4].copy_from_slice(&((count + 1) as u16).to_le_bytes());
            crate::csum::stamp_dx_tail(&self.sb, dir.ino, dir.generation, &mut old, 8);
            crate::csum::stamp_dx_tail(&self.sb, dir.ino, dir.generation, &mut sibling, 8);
            crate::csum::stamp_dx_tail(&self.sb, dir.ino, dir.generation, &mut parent, offset);
            let edits = alloc::vec![
                crate::jbd2::StagedBlock { target_lba: child_lba, data: old },
                crate::jbd2::StagedBlock { target_lba: parent_lba, data: parent },
            ];
            return self.append_dir_with_metadata(dir.ino, &sibling, edits, 0).map(|_| ());
        }
        if frames.len() > self.max_dx_levels() { return Err(MountError::DirFull); }
        self.htree_grow_root(dir, dir.ino, dir.generation)
    }

    /// Add one interior level below the fixed dx root. This is Linux's
    /// `dx_grow_indirect` shape for `EXT4_FEATURE_INCOMPAT_LARGEDIR`: the old
    /// root entries become children of one newly allocated node, while the
    /// root retains its fixed location and now contains one entry.
    /// # C: O(root index entries) + 2 metadata writes
    fn htree_grow_root(&self, dir_node: &Inode, dir_ino: u32, gen: u32)
        -> Result<(), MountError>
    {
        let bs = self.sb.block_size as usize;
        let physical = self.resolve_pblock(dir_node, 0)?;
        let guards = self.metadata_write_guards_for_lbas(&[physical]);
        let root = self.read_file_block_meta(dir_node, 0)?;
        let root_count = u16::from_le_bytes([root[0x22], root[0x23]]) as usize;
        let node_limit = crate::csum::dx_entry_limit(&self.sb, bs, 0x08);
        if root_count == 0 || root_count > node_limit as usize { return Err(MountError::DirFull); }
        let mut node = alloc::vec![0u8; bs];
        node[4..6].copy_from_slice(&(bs as u16).to_le_bytes());
        for k in 0..root_count {
            let src = 0x20 + k * 8;
            let dst = 0x08 + k * 8;
            node[dst..dst + 8].copy_from_slice(&root[src..src + 8]);
        }
        node[0x08..0x0A].copy_from_slice(&node_limit.to_le_bytes());
        node[0x0A..0x0C].copy_from_slice(&(root_count as u16).to_le_bytes());
        let node_lblk = u32::try_from(dir_node.size.div_ceil(bs as u64)).map_err(|_| MountError::BadBlock)?;
        crate::csum::stamp_dx_tail(&self.sb, dir_ino, gen, &mut node, 0x08);
        let mut r = root;
        r[0x1E] = r[0x1E].saturating_add(1);
        r[0x22..0x24].copy_from_slice(&1u16.to_le_bytes());
        r[0x24..0x28].copy_from_slice(&node_lblk.to_le_bytes());
        crate::csum::stamp_dx_tail(&self.sb, dir_ino, gen, &mut r, 0x20);
        let result = self.append_dir_with_metadata(dir_ino, &node,
            alloc::vec![crate::jbd2::StagedBlock { target_lba: physical, data: r }], 0).map(|_| ());
        drop(guards);
        result
    }
}
