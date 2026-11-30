use super::{Inode, Mount, MountError};

impl Mount {
    /// Grow the htree index a level when the dx block that must take a new
    /// `dx_entry` is full. Case A (a full dx_ROOT, single-level → two-level,
    /// Linux `ext4_dx_add_entry` root-overflow path): push all the root's
    /// dx_entries into a fresh dx_NODE, leave the root pointing at it with
    /// `indirect_levels=1`, then retry the split into the now-roomy node.
    /// # C: O(entries) + 1 node write + 1 root write
    #[allow(clippy::too_many_arguments)]
    pub(super) fn htree_grow(
        &self, dir_node: &Inode, dir_ino: u32, gen: u32,
        leaf_lblk: u32, dx_lblk: u32, count_off: usize, hash_version: u8,
        new_name: &[u8], new_ino: u32, new_ft: u8, parent_link: bool,
    ) -> Result<(), MountError> {
        let bs = self.sb.block_size as usize;

        // Case B: a full dx_NODE. Split it (move its upper-half dx_entries to
        // a new node) and add a dx_entry for the new node to the ROOT, then
        // retry the original insert. A full root grows one additional
        // interior level when INCOMPAT_LARGEDIR is present.
        if dx_lblk != 0 {
            let node = self.read_file_block_meta(dir_node, dx_lblk)?;
            let ncount = u16::from_le_bytes([node[count_off + 2], node[count_off + 3]]) as usize;
            let nlimit = crate::csum::dx_entry_limit(&self.sb, bs, count_off);
            let split = ncount / 2;
            if split == 0 || split >= ncount { return Err(MountError::DirFull); }
            let so = count_off + split * 8;
            let boundary_hash = u32::from_le_bytes([node[so], node[so + 1], node[so + 2], node[so + 3]]);

            // Root must have room for the new node's dx_entry. Linux's
            // LARGEDIR path grows the fixed root by inserting one new
            // interior node above its existing children when this happens.
            let root = self.read_file_block_meta(dir_node, 0)?;
            let root_count = u16::from_le_bytes([root[0x22], root[0x23]]) as usize;
            let root_limit = u16::from_le_bytes([root[0x20], root[0x21]]) as usize;
            if root_count >= root_limit {
                if root[0x1E] >= 2 || self.sb.feature_incompat & crate::superblock::INCOMPAT_LARGEDIR == 0 {
                    return Err(MountError::DirFull);
                }
                self.htree_grow_root(dir_node, dir_ino, gen)?;
                let d2 = self.read_inode(dir_ino)?;
                return self.htree_insert(&d2, dir_ino, gen, new_name, new_ino, new_ft, parent_link);
            }

            // Build the new node: fake header + upper-half entries; entry 0 is its
            // countlimit whose `block` is entries[split].block (implicit hash 0).
            let new_ncount = ncount - split;
            let mut newnode = alloc::vec![0u8; bs];
            newnode[4..6].copy_from_slice(&(bs as u16).to_le_bytes());
            for k in 0..new_ncount {
                let src = count_off + (split + k) * 8;
                let dof = count_off + k * 8;
                newnode[dof..dof + 8].copy_from_slice(&node[src..src + 8]);
            }
            newnode[count_off..count_off + 2].copy_from_slice(&nlimit.to_le_bytes());
            newnode[count_off + 2..count_off + 4].copy_from_slice(&(new_ncount as u16).to_le_bytes());

            // Old node keeps the lower half.
            let mut oldnode = node.clone();
            oldnode[count_off + 2..count_off + 4].copy_from_slice(&(split as u16).to_le_bytes());

            self.run_journaled(|m| {
                crate::csum::stamp_dx_tail(&self.sb, dir_ino, gen, &mut newnode, count_off);
                let new_node_lblk = m.append_dir_block(dir_ino, &newnode)?;
                crate::csum::stamp_dx_tail(&self.sb, dir_ino, gen, &mut oldnode, count_off);
                m.write_file_block_meta(dir_node, dx_lblk, &oldnode)?;
                // Insert {boundary_hash, new_node_lblk} into the root, sorted.
                let mut r = m.read_file_block_meta(dir_node, 0)?;
                let rc = u16::from_le_bytes([r[0x22], r[0x23]]) as usize;
                let mut i = 1usize;
                while i < rc {
                    let o = 0x20 + i * 8;
                    let h = u32::from_le_bytes([r[o], r[o + 1], r[o + 2], r[o + 3]]);
                    if h > boundary_hash { break; }
                    i += 1;
                }
                let src = 0x20 + i * 8;
                let end = 0x20 + rc * 8;
                r.copy_within(src..end, src + 8);
                r[src..src + 4].copy_from_slice(&boundary_hash.to_le_bytes());
                r[src + 4..src + 8].copy_from_slice(&new_node_lblk.to_le_bytes());
                r[0x22..0x24].copy_from_slice(&((rc as u16) + 1).to_le_bytes());
                crate::csum::stamp_dx_tail(&self.sb, dir_ino, gen, &mut r, 0x20);
                m.write_file_block_meta(dir_node, 0, &r)
            })?;

            // Retry the original insert: re-descends root → the correct (roomy) node.
            let d2 = self.read_inode(dir_ino)?;
            return self.htree_insert(&d2, dir_ino, gen, new_name, new_ino, new_ft, parent_link);
        }

        let root = self.read_file_block_meta(dir_node, 0)?;
        let root_count = u16::from_le_bytes([root[0x22], root[0x23]]) as usize;

        // Build the new dx_NODE: 8-byte fake dirent header (spans the block) then
        // the countlimit at 0x08 + the root's dx_entries copied verbatim.
        let node_count_off = 0x08usize;
        let node_limit = crate::csum::dx_entry_limit(&self.sb, bs, node_count_off);
        let mut node = alloc::vec![0u8; bs];
        node[4..6].copy_from_slice(&(bs as u16).to_le_bytes()); // fake dirent rec_len = bs
        // Copy root entries[0..root_count] (8 bytes each) → node entries[0..].
        for k in 0..root_count {
            let so = 0x20 + k * 8;
            let dof = node_count_off + k * 8;
            node[dof..dof + 8].copy_from_slice(&root[so..so + 8]);
        }
        // entry 0 in the node is the countlimit: set the node's own limit + the
        // (copied) count. Its `block` field (@+4, the hash-0 leaf) came from the
        // root's entry 0 above and is preserved.
        node[node_count_off..node_count_off + 2].copy_from_slice(&node_limit.to_le_bytes());
        node[node_count_off + 2..node_count_off + 4].copy_from_slice(&(root_count as u16).to_le_bytes());

        let node_lblk = self.run_journaled(|m| {
            let node_lblk = m.append_dir_block(dir_ino, &{
                let mut n = node.clone();
                crate::csum::stamp_dx_tail(&self.sb, dir_ino, gen, &mut n, node_count_off);
                n
            })?;
            // Rewrite the root to a single entry pointing at the node, depth 1.
            let mut r = m.read_file_block_meta(dir_node, 0)?;
            r[0x1E] = 1; // indirect_levels = 1
            // entry0 = {limit@0x20 (unchanged), count@0x22, block@0x24}; the root
            // now holds ONE entry pointing at the node.
            r[0x22..0x24].copy_from_slice(&1u16.to_le_bytes()); // count = 1
            r[0x24..0x28].copy_from_slice(&node_lblk.to_le_bytes());
            crate::csum::stamp_dx_tail(&self.sb, dir_ino, gen, &mut r, 0x20);
            m.write_file_block_meta(dir_node, 0, &r)?;
            Ok(node_lblk)
        })?;

        // Re-read the inode: `append_block` above grew the extent tree with the
        // new node block, and the passed `dir_node` is now stale (it can't
        // resolve `node_lblk`). The leaf is reached through the node; retry there.
        let d2 = self.read_inode(dir_ino)?;
        self.htree_split(&d2, dir_ino, gen, leaf_lblk, node_lblk, node_count_off,
                         hash_version, new_name, new_ino, new_ft, parent_link)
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
        self.run_journaled(|m| {
            let node_lblk = m.append_dir_block(dir_ino, &{
                let mut n = node.clone();
                crate::csum::stamp_dx_tail(&self.sb, dir_ino, gen, &mut n, 0x08);
                n
            })?;
            let mut r = m.read_file_block_meta(dir_node, 0)?;
            r[0x1E] = r[0x1E].saturating_add(1);
            r[0x22..0x24].copy_from_slice(&1u16.to_le_bytes());
            r[0x24..0x28].copy_from_slice(&node_lblk.to_le_bytes());
            crate::csum::stamp_dx_tail(&self.sb, dir_ino, gen, &mut r, 0x20);
            m.write_file_block_meta(dir_node, 0, &r)
        })
    }
}
