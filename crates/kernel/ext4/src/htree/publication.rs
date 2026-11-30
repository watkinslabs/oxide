use super::{dir, Mount, MountError, PreparedDirInsert, EXT4_INDEX_FL};

impl Mount {
    /// Convert a FULL single-block linear directory to an INDEXED (htree) one
    /// (Linux `make_indexed_dir`): move block 0's real entries to a fresh leaf,
    /// reformat block 0 as a dx_root pointing at it, set EXT4_INDEX_FL, then
    /// insert `(name → child)` through the now-indexed htree path. This is what
    /// keeps directory lookup O(log N) instead of letting a linear dir grow
    /// unbounded. # C: O(entries) + 3 block writes
    pub(crate) fn htree_create<'m, 'n>(
        &'m self, dir_ino: u32, gen: u32, name: &'n [u8], child_ino: u32, file_type: u8,
    ) -> Result<PreparedDirInsert<'m, 'n>, MountError> {
        let bs = self.sb.block_size as usize;
        let usable = crate::csum::dir_usable_len(&self.sb, bs);
        let dir_node = self.read_inode(dir_ino)?;
        let physical = self.resolve_pblock(&dir_node, 0)?;
        let guards = self.metadata_write_guards_for_lbas(&[physical]);

        // Collect block 0's real entries (everything but `.` and `..`).
        let blk0 = self.read_file_block_meta(&dir_node, 0)?;
        let mut dotdot = dir_ino;
        let mut reals: alloc::vec::Vec<(u32, u32, u8, alloc::vec::Vec<u8>)> = alloc::vec::Vec::new();
        dir::iter_active(&blk0[..usable.min(blk0.len())], |e| {
            if e.name == b"." {}
            else if e.name == b".." { dotdot = e.inode; }
            else { reals.push((0, e.inode, e.file_type, e.name.to_vec())); }
            true
        }).map_err(MountError::Dir)?;

        // The single leaf holds every real entry (it has more room than block 0
        // did — no `.`/`..` — so a full block 0's entries fit with the new one).
        let leaf = self.build_leaf_block(bs, usable, &reals, dir_ino, gen)?;

        // Reformat block 0 as a dx_root: dot(12) + dotdot(12, rec_len spans the
        // rest to hide the index from a linear reader) + dx_root_info + entries[0].
        let mut root = alloc::vec![0u8; bs];
        root[0..4].copy_from_slice(&dir_ino.to_le_bytes());
        root[4..6].copy_from_slice(&12u16.to_le_bytes());
        root[6] = 1; root[7] = dir::DT_DIR; root[8] = b'.';
        root[12..16].copy_from_slice(&dotdot.to_le_bytes());
        root[16..18].copy_from_slice(&((bs - 12) as u16).to_le_bytes());
        root[18] = 2; root[19] = dir::DT_DIR; root[20] = b'.'; root[21] = b'.';
        root[0x1C] = self.sb.def_hash_version; // dx_root_info.hash_version
        root[0x1D] = 8;                        // info_length
        root[0x1E] = 0;                        // indirect_levels
        let root_limit = crate::csum::dx_entry_limit(&self.sb, bs, 0x20);
        root[0x20..0x22].copy_from_slice(&root_limit.to_le_bytes()); // entry0.limit
        root[0x22..0x24].copy_from_slice(&1u16.to_le_bytes());       // entry0.count

        let leaf_lblk = u32::try_from(dir_node.size.div_ceil(bs as u64)).map_err(|_| MountError::BadBlock)?;
        root[0x24..0x28].copy_from_slice(&leaf_lblk.to_le_bytes());
        crate::csum::stamp_dx_tail(&self.sb, dir_ino, gen, &mut root, 0x20);
        self.append_dir_with_metadata(dir_ino, &leaf,
            alloc::vec![crate::jbd2::StagedBlock { target_lba: physical, data: root }], EXT4_INDEX_FL)?;
        drop(guards);

        // Now indexed — insert the triggering entry through the htree path.
        let d2 = self.read_inode(dir_ino)?;
        self.prepare_htree_insert(&d2, dir_ino, gen, name, child_ino, file_type)
    }

}
