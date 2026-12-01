mod publication;

use crate::inode::{self, I_BLOCK_LEN};
use crate::mount::{Mount, MountError};
use alloc::vec::Vec;

use super::EXT4_MAX_EXTENT_DEPTH;

impl Mount {
    /// Append one filesystem block to `ino` through the journaled extent path.
    /// # C: O(N_extents) + 1 alloc + 2 block I/Os
    pub fn append_block(&self, ino: u32, data: &[u8]) -> Result<u32, MountError> {
        if self.current_handle() { return self.run_journaled_joined(|m| m.append_block_inner(ino, data, None)); }
        let mut plan = crate::mount::budgets::CreditPlan::new(self);
        self.plan_mapping_growth(&mut plan, ino, 1)?;
        self.plan_inode_quota(&mut plan, ino)?;
        // Directory data is journal metadata even in ordered mode.
        plan.add_unknown_metadata(1)?;
        self.run_journaled(plan.finish()?, |m| m.append_block_inner(ino, data, None))
    }

    /// Append a block and publish the updated inode image already held by the
    /// caller. Linux keeps this live mapping in `struct inode` across
    /// `ext4_mkdir`; requiring a reread after the append leaves a newly created
    /// directory with an empty extent tree and makes its first child fail.
    pub(crate) fn append_block_with_inode(
        &self, ino: u32, data: &[u8], live: &mut inode::Inode,
    ) -> Result<u32, MountError> {
        self.run_journaled_joined(|m| m.append_block_inner(ino, data, Some(live)))
    }

    pub(super) fn append_block_inner(
        &self, ino: u32, data: &[u8], mut live: Option<&mut inode::Inode>,
    ) -> Result<u32, MountError> {
        let bs = self.sb.block_size as usize;
        if data.len() != bs {
            return Err(MountError::Inode(inode::InodeError::BadLen));
        }
        let (mut ino_bytes, ino_byte_off) = self.read_inode_bytes(ino)?;
        let mut raw = self.decode_inode_slot(ino, ino_byte_off, &ino_bytes)?;
        let cur_size = raw.size;
        let new_logical = cur_size.div_ceil(bs as u64) as u32;
        let new_size = cur_size + bs as u64;
        if raw.is_reg() && cur_size % bs as u64 == 0 {
            // Regular-file allocation, PA claims and error cleanup have one
            // owner shared with ordinary writes. Directory/partial-block
            // append retains its distinct block-publication semantics below.
            self.write_inode_layout(ino, &mut raw, cur_size, data, None)
                .map_err(|error| error.finish(self, ino))?;
            if let Some(node) = live { *node = self.read_inode(ino)?; }
            return Ok(new_logical);
        }
        if raw.i_flags & inode::EXT4_EXTENTS_FL == 0 && raw.i_flags & inode::EXT4_INLINE_DATA_FL == 0 {
            self.write_legacy_at_inner(ino, u64::from(new_logical) * bs as u64, data, None, None)?;
            if let Some(node) = live { *node = self.read_inode(ino)?; }
            return Ok(new_logical);
        }
        let result = self.insert_logical_block_with_inode_bytes(
            ino, &mut ino_bytes, ino_byte_off, new_logical, data, new_size,
            false, false, None, self.sb.sectors_per_cluster(), true);
        if result.is_ok() { self.publish_appended_inode(&mut live, ino, &ino_bytes)?; }
        result
    }

    fn publish_appended_inode(
        &self,
        live: &mut Option<&mut inode::Inode>, ino: u32, bytes: &[u8],
    ) -> Result<(), MountError> {
        let Some(live) = live.as_deref_mut() else { return Ok(()); };
        let mut updated = inode::Inode::parse(bytes, &self.sb)?;
        updated.ino = ino;
        *live = updated;
        Ok(())
    }

    /// Map one unwritten block using an inode image already carried by the
    /// caller. The image is updated by `persist_inode_after_append`, so a
    /// multi-block fallocate request does not reread the inode table for every
    /// logical block. # C: O(extents) + one metadata publication
    pub(super) fn map_unwritten_block_inner_with_inode_bytes(
        &self, ino: u32, ino_bytes: &mut alloc::vec::Vec<u8>, ino_byte_off: u64,
        logical: u32, new_size: u64, physical: Option<u64>,
    ) -> Result<u32, MountError> {
        self.map_unwritten_block_inner_with_charge(
            ino, ino_bytes, ino_byte_off, logical, new_size, physical,
            self.sb.cluster_ratio, true)
    }

    pub(super) fn map_unwritten_block_inner_with_charge(
        &self, ino: u32, ino_bytes: &mut alloc::vec::Vec<u8>, ino_byte_off: u64,
        logical: u32, new_size: u64, physical: Option<u64>, charge_blocks: u32,
        cleanup_cluster: bool,
    ) -> Result<u32, MountError> {
        self.insert_logical_block_with_inode_bytes(
            ino, ino_bytes, ino_byte_off, logical, &[], new_size, true, false, physical,
            u64::from(charge_blocks) * u64::from(self.sb.sectors_per_block()), cleanup_cluster)
    }

    /// Allocate + map `logical` as a WRITTEN extent WITHOUT writing `data` now:
    /// the caller writes the block content later (coalesced with adjacent
    /// blocks into one large device request). The returned physical block IS the
    /// final data location, so a later direct `write_byte_range` to it (before
    /// the batch commit) satisfies data=ordered. Distinct from `unwritten`
    /// (which marks the extent unwritten and serves zeros on read).
    pub(super) fn alloc_written_block_defer_with_physical(
        &self, ino: u32, ino_bytes: &mut alloc::vec::Vec<u8>, ino_byte_off: u64,
        logical: u32, new_size: u64, physical: Option<u64>,
    ) -> Result<u32, MountError> {
        self.alloc_written_block_defer_with_charge(
            ino, ino_bytes, ino_byte_off, logical, new_size, physical,
            self.sb.cluster_ratio, true)
    }

    pub(super) fn alloc_written_block_defer_with_charge(
        &self, ino: u32, ino_bytes: &mut alloc::vec::Vec<u8>, ino_byte_off: u64,
        logical: u32, new_size: u64, physical: Option<u64>, charge_blocks: u32,
        cleanup_cluster: bool,
    ) -> Result<u32, MountError> {
        self.insert_logical_block_with_inode_bytes(ino, ino_bytes, ino_byte_off, logical, &[],
            new_size, false, true, physical,
            u64::from(charge_blocks) * u64::from(self.sb.sectors_per_block()), cleanup_cluster)
    }

    /// Directory entries belong to the transaction which publishes their extent.
    /// # C: O(one filesystem block)
    pub(super) fn write_new_extent_block(&self, ino_bytes: &[u8], phys: u64, data: &[u8])
        -> Result<(), MountError>
    {
        let off = phys * u64::from(self.sb.block_size);
        let mode = u16::from_le_bytes([ino_bytes[0], ino_bytes[1]]);
        if mode & inode::S_IFMT == inode::S_IFDIR { self.metadata_write(off, data) }
        else {
            let flags = u32::from_le_bytes(ino_bytes[0x20..0x24].try_into().unwrap());
            self.write_data_byte_range(self.inode_data_mode(mode, flags), off, data)
        }
    }

    /// `unwritten`: map the block as a preallocated UNWRITTEN extent — allocate
    /// the block but do NOT write `data` (reads serve zeros until a later write
    /// converts it). This is the O(1)-I/O fallocate path (Linux
    /// `ext4_ext_map_blocks` with `EXT4_GET_BLOCKS_UNWRIT_EXT`).
    /// `defer_data`: allocate + map a WRITTEN extent but skip the inline data
    /// write (caller writes it later, coalesced). Mutually exclusive with
    /// `unwritten`.
    pub(super) fn insert_logical_block_with_inode_bytes(
        &self,
        ino: u32,
        ino_bytes: &mut alloc::vec::Vec<u8>,
        ino_byte_off: u64,
        logical: u32,
        data: &[u8],
        new_size: u64,
        unwritten: bool,
        defer_data: bool,
        physical: Option<u64>,
        data_sectors: u64,
        cleanup_cluster: bool,
    ) -> Result<u32, MountError> {
        self.insert_logical_block_with_metadata(ino, ino_bytes, ino_byte_off, logical, data, new_size,
            unwritten, defer_data, physical, data_sectors, cleanup_cluster, Vec::new())
    }

    pub(super) fn insert_logical_block_with_metadata(
        &self, ino: u32, ino_bytes: &mut Vec<u8>, ino_byte_off: u64, logical: u32,
        data: &[u8], new_size: u64, unwritten: bool, defer_data: bool, physical: Option<u64>,
        data_sectors: u64,
        cleanup_cluster: bool,
        prepared: Vec<crate::jbd2::StagedBlock>,
    ) -> Result<u32, MountError> {
        let mut data_block = physical;
        let result = self.insert_owned_block(ino, ino_bytes, ino_byte_off, logical, data, new_size,
            unwritten, defer_data, &mut data_block, data_sectors, prepared);
        // Until the extent root publishes, this call owns the primary block,
        // including one supplied from a preallocation or mballoc run.
        if cleanup_cluster {
            if let Some(unlinked) = data_block {
                if let Err(cleanup) = self.free_unpublished_blocks(&[unlinked]) {
                    return Err(result.err().unwrap_or(cleanup));
                }
            }
        }
        result
    }

    fn insert_owned_block(
        &self,
        ino: u32,
        ino_bytes: &mut alloc::vec::Vec<u8>,
        ino_byte_off: u64,
        logical: u32,
        data: &[u8],
        new_size: u64,
        unwritten: bool,
        defer_data: bool,
        data_block: &mut Option<u64>, data_sectors: u64,
        prepared: Vec<crate::jbd2::StagedBlock>,
    ) -> Result<u32, MountError> {
        let mut i_block: [u8; I_BLOCK_LEN] = {
            let mut b = [0u8; I_BLOCK_LEN];
            b.copy_from_slice(&ino_bytes[0x28..0x28 + I_BLOCK_LEN]);
            b
        };
        let hdr = inode::parse_extent_header(&i_block)?;
        if hdr.depth > EXT4_MAX_EXTENT_DEPTH { return Err(MountError::DepthUnsupported); }
        if hdr.depth == 0 {
            return self.insert_inline_sorted(ino, ino_bytes, ino_byte_off, &mut i_block, hdr,
                new_size, logical, data, unwritten, defer_data, data_block, data_sectors, prepared);
        }

        let gen = Self::inode_generation(ino_bytes);
        let leaf_extents = self.leaf_extents_for_insert(&i_block, &hdr, logical)?;
        if Self::extent_vec_contains(&leaf_extents, logical) {
            // A coupled directory publication requires a genuinely new map;
            // an unwritten existing extent must not swallow its metadata.
            return if prepared.is_empty() { Ok(logical) } else { Err(MountError::BadBlock) };
        }

        let only_leaf = if hdr.depth == 1 && hdr.entries == 1 {
            Some(inode::parse_extent_idx(&i_block, &hdr, 0).ok_or(MountError::NotFound)?.leaf_lba())
        } else { None };
        let hint_group = Self::extent_hint_group(self, &leaf_extents, logical);
        let metadata_sectors = self.sb.sectors_per_cluster();
        // Linux charges each allocation as it happens, never a prediction:
        // block allocation charges quota BEFORE handing out the block, and
        // that same charge call is what updates i_blocks — so i_blocks and
        // quota are one act. The allocation owner supplies a block-sized
        // charge on ordinary ext4, a full cluster charge on BIGALLOC, and zero
        // for an implied mapping. The extent-tree
        // metadata blocks are charged below, once the merge-aware insert says
        // how many of them the tree really needs (`ext4_ext_new_meta_block`
        // charges its own via the same path).
        let prev_i_blocks = inode::i_blocks(ino_bytes, &self.sb)?;
        let data_charged = prev_i_blocks.checked_add(data_sectors).ok_or(MountError::BadBlock)?;
        if let Err(e) = self.account_i_blocks_delta64(ino, prev_i_blocks, data_charged) {
            return Err(e);
        }

        let phys = match *data_block {
            Some(phys) => phys,
            None => match self.alloc_extent_data_block_flags(
                ino, logical, hint_group, self.data_reserve_flags(ino)) {
                Ok(phys) => { *data_block = Some(phys); phys },
                Err(e) => {
                    return Err(self.rollback_i_blocks_delta64(ino, data_charged, prev_i_blocks, e));
                }
            },
        };
        let new_extent = if unwritten {
            Self::extent_for_unwritten(logical, phys, 1)
        } else {
            if !defer_data {
                if let Err(e) = self.write_new_extent_block(ino_bytes, phys, data) {
                    return Err(self.rollback_insert_charge(ino, prev_i_blocks, data_charged, &[], e));
                }
            }
            Self::extent_for(logical, phys)
        };

        // Simulate with the REAL extent (physical block included): whether the
        // leaf grows an entry or merges into its neighbour decides whether a
        // metadata block gets allocated at all. Simulating with a placeholder
        // physical block never merges, so it over-predicts the entry count and
        // charges metadata blocks that are never allocated.
        let mut simulated_extents = leaf_extents;
        if let Err(e) = Self::insert_extent_record(&mut simulated_extents, new_extent) {
            return Err(self.rollback_insert_charge(ino, prev_i_blocks, data_charged, &[], e));
        }
        // A single external leaf whose merged records fit in the inode can be
        // dropped in this transaction. Retire that node's allocation cluster;
        // the data owner's independent charge may be one cluster or zero for
        // an implied mapping.
        if let Some(leaf) = only_leaf.filter(|_| simulated_extents.len() <= 4 && prepared.is_empty()) {
            Self::write_inline_extents(&mut i_block, inode::ExtentHeader { max: 4, ..hdr }, &simulated_extents);
            let collapsed = data_charged.checked_sub(metadata_sectors).ok_or(MountError::BadBlock)?;
            if let Err(e) = self.account_i_blocks_delta64(ino, data_charged, collapsed) {
                return Err(self.rollback_insert_charge(ino, prev_i_blocks, data_charged, &[], e));
            }
            let result = self.persist_inode_after_append(ino, ino_bytes, ino_byte_off, &i_block,
                new_size, collapsed, Vec::new(), Some(leaf));
            if let Err(e) = result {
                return Err(e);
            }
            *data_block = None;
            return Ok(logical);
        }
        let extra_meta_sectors = match self.extra_meta_sectors_for_insert(&i_block, &hdr, logical, simulated_extents.len()) {
            Ok(v) => v,
            Err(e) => return Err(self.rollback_insert_charge(ino, prev_i_blocks, data_charged, &[], e)),
        };
        let charged_i_blocks = data_charged.checked_add(extra_meta_sectors).ok_or(MountError::BadBlock)?;
        if let Err(e) = self.account_i_blocks_delta64(ino, data_charged, charged_i_blocks) {
            return Err(self.rollback_insert_charge(ino, prev_i_blocks, data_charged, &[], e));
        }

        let mut path = prepared;
        let insert = self.insert_into_inline_root(ino, gen, &mut i_block, hdr, logical, new_extent, hint_group, &mut path);
        let (actual_extra_meta_sectors, allocated_meta_blocks) = match insert {
            Ok(r) => r,
            Err(e) => {
                return Err(self.rollback_insert_charge(ino, prev_i_blocks, charged_i_blocks, &[], e));
            }
        };
        if actual_extra_meta_sectors != extra_meta_sectors {
            self.free_allocated_blocks(&allocated_meta_blocks);
            return Err(self.rollback_insert_charge(ino, prev_i_blocks, charged_i_blocks, &[], MountError::CorruptExtentTree));
        }
        if let Err(e) = self.persist_inode_after_append(ino, ino_bytes, ino_byte_off, &i_block, new_size, charged_i_blocks, path, None) {
            self.free_allocated_blocks(&allocated_meta_blocks);
            return Err(e);
        }
        *data_block = None;
        Ok(logical)
    }

}
