use crate::inode::{self, Extent, I_BLOCK_LEN};
use crate::mount::{Mount, MountError};
use crate::jbd2::StagedBlock;
use alloc::vec::Vec;

use super::{EXT4_MAX_EXTENT_DEPTH, ExtentInsertResult};

impl Mount {
    pub(super) fn insert_into_inline_root(
        &self,
        ino: u32,
        gen: u32,
        i_block: &mut [u8; I_BLOCK_LEN],
        hdr: inode::ExtentHeader,
        logical: u32,
        new_extent: Extent,
        hint_group: u32, path: &mut Vec<StagedBlock>,
    ) -> Result<(u64, Vec<u64>), MountError> {
        let bs = self.sb.block_size as usize;
        let metadata_sectors = self.sb.sectors_per_cluster();
        let child_n = Self::inline_child_index_for_insert(i_block, &hdr, logical)?;
        let child_idx = inode::parse_extent_idx(i_block, &hdr, child_n).ok_or(MountError::NotFound)?;
        let mut child = self.insert_into_extent_node(ino, gen, child_idx.leaf_lba(), hdr.depth - 1, logical, new_extent, hint_group, path)?;

        let mut idxs = Self::inline_indices(i_block, &hdr)?;
        idxs[child_n as usize].block = child.first_block;
        if let Some(right) = child.split {
            idxs.push(right);
        }
        idxs.sort_unstable_by_key(|idx| idx.block);

        let mut extra_meta_sectors = child.extra_meta_sectors;
        if idxs.len() <= hdr.max as usize {
            Self::write_inline_indices(i_block, hdr, &idxs);
            return Ok((extra_meta_sectors, child.allocated_meta_blocks));
        }

        if hdr.depth >= EXT4_MAX_EXTENT_DEPTH {
            self.free_allocated_blocks(&child.allocated_meta_blocks);
            return Err(MountError::ExtentTreeFull);
        }

        let (left_idxs, right_idxs) = Self::split_indices_for_node(&idxs);
        let node_max = crate::csum::extent_block_max(&self.sb, bs);
        if left_idxs.len() > node_max as usize || right_idxs.len() > node_max as usize {
            self.free_allocated_blocks(&child.allocated_meta_blocks);
            return Err(MountError::ExtentTreeFull);
        }

        // Linux calls ext4_new_meta_blocks once per extent node. On BIGALLOC
        // each node consequently owns a distinct allocation cluster; placing
        // two independently retired nodes in one cluster would make either
        // free invalidate the other.
        let left_lba = match self.alloc_block_nofail(hint_group) {
            Ok(block) => block,
            Err(e) => {
                self.free_allocated_blocks(&child.allocated_meta_blocks);
                return Err(e);
            }
        };
        let right_lba = match self.alloc_block_nofail(hint_group) {
            Ok(block) => block,
            Err(e) => {
                self.free_allocated_blocks(&[left_lba]);
                self.free_allocated_blocks(&child.allocated_meta_blocks);
                return Err(e);
            }
        };
        extra_meta_sectors = extra_meta_sectors.checked_add(
            metadata_sectors.checked_mul(2).ok_or(MountError::BadBlock)?)
            .ok_or(MountError::BadBlock)?;

        let mut left_buf = alloc::vec![0u8; bs];
        let left_hdr = inode::ExtentHeader {
            magic: inode::EXT4_EXT_MAGIC,
            entries: left_idxs.len() as u16,
            max: node_max,
            depth: hdr.depth,
            generation: 0,
        };
        Self::write_slice_indices(&mut left_buf, left_hdr, &left_idxs);
        if let Err(e) = self.stage_extent_block(path, ino, gen, left_lba, left_buf) {
            let _ = self.free_unpublished_blocks(&[right_lba]);
            let _ = self.free_unpublished_blocks(&[left_lba]);
            self.free_allocated_blocks(&child.allocated_meta_blocks);
            return Err(e);
        }

        let mut right_buf = alloc::vec![0u8; bs];
        let right_hdr = inode::ExtentHeader {
            magic: inode::EXT4_EXT_MAGIC,
            entries: right_idxs.len() as u16,
            max: node_max,
            depth: hdr.depth,
            generation: 0,
        };
        Self::write_slice_indices(&mut right_buf, right_hdr, &right_idxs);
        if let Err(e) = self.stage_extent_block(path, ino, gen, right_lba, right_buf) {
            let _ = self.free_unpublished_blocks(&[right_lba]);
            let _ = self.free_unpublished_blocks(&[left_lba]);
            self.free_allocated_blocks(&child.allocated_meta_blocks);
            return Err(e);
        }

        for b in i_block.iter_mut() { *b = 0; }
        let new_root_hdr = inode::ExtentHeader {
            magic: inode::EXT4_EXT_MAGIC,
            entries: 2,
            max: 4,
            depth: hdr.depth + 1,
            generation: 0,
        };
        inode::write_extent_header(i_block, &new_root_hdr);
        inode::write_extent_idx(i_block, 0, &Self::idx_for_lba(left_idxs[0].block, left_lba));
        inode::write_extent_idx(i_block, 1, &Self::idx_for_lba(right_idxs[0].block, right_lba));

        child.allocated_meta_blocks.push(left_lba);
        child.allocated_meta_blocks.push(right_lba);
        Ok((extra_meta_sectors, child.allocated_meta_blocks))
    }

    pub(super) fn insert_into_extent_node(
        &self,
        ino: u32,
        gen: u32,
        lba: u64,
        depth: u16,
        logical: u32,
        new_extent: Extent,
        hint_group: u32, path: &mut Vec<StagedBlock>,
    ) -> Result<ExtentInsertResult, MountError> {
        let bs = self.sb.block_size as usize;
        let metadata_sectors = self.sb.sectors_per_cluster();
        let mut buf = self.read_metadata_block(lba)?;
        let hdr = inode::parse_extent_header_slice(&buf)?;
        if hdr.depth != depth {
            return Err(MountError::DepthUnsupported);
        }

        if depth == 0 {
            let mut extents = Self::slice_extents(&buf, &hdr)?;
            if Self::extent_vec_contains(&extents, logical) {
                return Ok(ExtentInsertResult {
                    first_block: extents.first().map(|e| e.block).unwrap_or(logical),
                    split: None,
                    extra_meta_sectors: 0,
                    allocated_meta_blocks: Vec::new(),
                });
            }
            Self::insert_extent_record(&mut extents, new_extent)?;
            if extents.len() <= hdr.max as usize {
                let mut new_hdr = hdr;
                new_hdr.entries = extents.len() as u16;
                Self::write_slice_extents(&mut buf, new_hdr, &extents);
                self.stage_extent_block(path, ino, gen, lba, buf)?;
                return Ok(ExtentInsertResult {
                    first_block: extents[0].block,
                    split: None,
                    extra_meta_sectors: 0,
                    allocated_meta_blocks: Vec::new(),
                });
            }

            let (left, right) = Self::split_extents_for_leaf(&extents);
            let right_lba = self.alloc_block_nofail(hint_group)?;
            let mut right_buf = alloc::vec![0u8; bs];
            let right_hdr = inode::ExtentHeader {
                magic: inode::EXT4_EXT_MAGIC,
                entries: right.len() as u16,
                max: hdr.max,
                depth: 0,
                generation: 0,
            };
            Self::write_slice_extents(&mut right_buf, right_hdr, &right);
            if let Err(e) = self.stage_extent_block(path, ino, gen, right_lba, right_buf) {
                let _ = self.free_unpublished_blocks(&[right_lba]);
                return Err(e);
            }
            let mut left_hdr = hdr;
            left_hdr.entries = left.len() as u16;
            Self::write_slice_extents(&mut buf, left_hdr, &left);
            if let Err(e) = self.stage_extent_block(path, ino, gen, lba, buf) {
                let _ = self.free_unpublished_blocks(&[right_lba]);
                return Err(e);
            }

            return Ok(ExtentInsertResult {
                first_block: left[0].block,
                split: Some(Self::idx_for_lba(right[0].block, right_lba)),
                extra_meta_sectors: metadata_sectors,
                allocated_meta_blocks: alloc::vec![right_lba],
            });
        }

        let child_n = Self::slice_child_index_for_insert(&buf, &hdr, logical)?;
        let child_idx = inode::parse_extent_idx_slice(&buf, &hdr, child_n).ok_or(MountError::NotFound)?;
        let mut child = self.insert_into_extent_node(
            ino,
            gen,
            child_idx.leaf_lba(),
            depth - 1,
            logical,
            new_extent,
            hint_group, path,
        )?;

        let mut idxs = Self::slice_indices(&buf, &hdr)?;
        idxs[child_n as usize].block = child.first_block;
        if let Some(right) = child.split {
            idxs.push(right);
        }
        idxs.sort_unstable_by_key(|idx| idx.block);

        let mut extra_meta_sectors = child.extra_meta_sectors;
        if idxs.len() <= hdr.max as usize {
            let mut new_hdr = hdr;
            new_hdr.entries = idxs.len() as u16;
            Self::write_slice_indices(&mut buf, new_hdr, &idxs);
            if let Err(e) = self.stage_extent_block(path, ino, gen, lba, buf) {
                self.free_allocated_blocks(&child.allocated_meta_blocks);
                return Err(e);
            }
            return Ok(ExtentInsertResult {
                first_block: idxs[0].block,
                split: None,
                extra_meta_sectors,
                allocated_meta_blocks: child.allocated_meta_blocks,
            });
        }

        let (left_idxs, right_idxs) = Self::split_indices_for_node(&idxs);
        let right_lba = match self.alloc_block_nofail(hint_group) {
            Ok(lba) => lba,
            Err(e) => {
                self.free_allocated_blocks(&child.allocated_meta_blocks);
                return Err(e);
            }
        };
        extra_meta_sectors = extra_meta_sectors.checked_add(metadata_sectors)
            .ok_or(MountError::BadBlock)?;
        let mut right_buf = alloc::vec![0u8; bs];
        let right_hdr = inode::ExtentHeader {
            magic: inode::EXT4_EXT_MAGIC,
            entries: right_idxs.len() as u16,
            max: hdr.max,
            depth,
            generation: 0,
        };
        Self::write_slice_indices(&mut right_buf, right_hdr, &right_idxs);
        if let Err(e) = self.stage_extent_block(path, ino, gen, right_lba, right_buf) {
            let _ = self.free_unpublished_blocks(&[right_lba]);
            self.free_allocated_blocks(&child.allocated_meta_blocks);
            return Err(e);
        }
        let mut left_hdr = hdr;
        left_hdr.entries = left_idxs.len() as u16;
        Self::write_slice_indices(&mut buf, left_hdr, &left_idxs);
        if let Err(e) = self.stage_extent_block(path, ino, gen, lba, buf) {
            let _ = self.free_unpublished_blocks(&[right_lba]);
            self.free_allocated_blocks(&child.allocated_meta_blocks);
            return Err(e);
        }
        child.allocated_meta_blocks.push(right_lba);

        Ok(ExtentInsertResult {
            first_block: left_idxs[0].block,
            split: Some(Self::idx_for_lba(right_idxs[0].block, right_lba)),
            extra_meta_sectors,
            allocated_meta_blocks: child.allocated_meta_blocks,
        })
    }

    pub(super) fn leaf_extents_for_insert(
        &self,
        i_block: &[u8; I_BLOCK_LEN],
        hdr: &inode::ExtentHeader,
        logical: u32,
    ) -> Result<Vec<Extent>, MountError> {
        if hdr.depth == 0 {
            return Self::inline_extents(i_block, hdr);
        }

        let mut child_lba = {
            let child_n = Self::inline_child_index_for_insert(i_block, hdr, logical)?;
            inode::parse_extent_idx(i_block, hdr, child_n).ok_or(MountError::NotFound)?.leaf_lba()
        };
        let mut depth = hdr.depth - 1;
        loop {
            let buf = self.read_metadata_block(child_lba)?;
            let child_hdr = inode::parse_extent_header_slice(&buf)?;
            if child_hdr.depth != depth {
                return Err(MountError::DepthUnsupported);
            }
            if depth == 0 {
                return Self::slice_extents(&buf, &child_hdr);
            }
            let child_n = Self::slice_child_index_for_insert(&buf, &child_hdr, logical)?;
            child_lba = inode::parse_extent_idx_slice(&buf, &child_hdr, child_n)
                .ok_or(MountError::NotFound)?
                .leaf_lba();
            depth -= 1;
        }
    }

    pub(super) fn extra_meta_sectors_for_insert(
        &self,
        i_block: &[u8; I_BLOCK_LEN],
        hdr: &inode::ExtentHeader,
        logical: u32,
        inserted_leaf_entries: usize,
    ) -> Result<u64, MountError> {
        let metadata_sectors = self.sb.sectors_per_cluster();
        let mut ancestors: Vec<(u16, u16)> = Vec::new();
        ancestors.push((hdr.entries, hdr.max));

        let mut child_lba = {
            let child_n = Self::inline_child_index_for_insert(i_block, hdr, logical)?;
            inode::parse_extent_idx(i_block, hdr, child_n).ok_or(MountError::NotFound)?.leaf_lba()
        };
        let mut depth = hdr.depth - 1;
        loop {
            let buf = self.read_metadata_block(child_lba)?;
            let child_hdr = inode::parse_extent_header_slice(&buf)?;
            if child_hdr.depth != depth {
                return Err(MountError::DepthUnsupported);
            }
            if depth == 0 {
                if inserted_leaf_entries <= child_hdr.max as usize {
                    return Ok(0);
                }
                break;
            }
            ancestors.push((child_hdr.entries, child_hdr.max));
            let child_n = Self::slice_child_index_for_insert(&buf, &child_hdr, logical)?;
            child_lba = inode::parse_extent_idx_slice(&buf, &child_hdr, child_n)
                .ok_or(MountError::NotFound)?
                .leaf_lba();
            depth -= 1;
        }

        let mut extra = metadata_sectors;
        for (level, (entries, max)) in ancestors.iter().rev().enumerate() {
            if (*entries as usize) < (*max as usize) {
                return Ok(extra);
            }
            if level == ancestors.len() - 1 {
                if hdr.depth >= EXT4_MAX_EXTENT_DEPTH { return Err(MountError::ExtentTreeFull); }
                return extra.checked_add(
                    metadata_sectors.checked_mul(2).ok_or(MountError::BadBlock)?)
                    .ok_or(MountError::BadBlock);
            }
            extra = extra.checked_add(metadata_sectors).ok_or(MountError::BadBlock)?;
        }
        Ok(extra)
    }

    pub(super) fn free_allocated_blocks(&self, blocks: &[u64]) {
        let _ = self.free_unpublished_blocks(blocks);
    }

    pub(super) fn rollback_insert_charge(
        &self, ino: u32, prev_i_blocks: u64, charged_i_blocks: u64,
        meta_blocks: &[u64], err: MountError,
    ) -> MountError {
        let error = self.rollback_i_blocks_delta64(ino, charged_i_blocks, prev_i_blocks, err);
        self.free_allocated_blocks(meta_blocks);
        error
    }

    pub(super) fn insert_inline_sorted(
        &self, ino: u32, ino_bytes: &mut alloc::vec::Vec<u8>, ino_byte_off: u64,
        i_block: &mut [u8; I_BLOCK_LEN], hdr: inode::ExtentHeader,
        new_size: u64, logical: u32, data: &[u8], unwritten: bool, defer_data: bool,
        data_block: &mut Option<u64>, data_sectors: u64,
        prepared: Vec<crate::jbd2::StagedBlock>,
    ) -> Result<u32, MountError> {
        let bs = self.sb.block_size as usize;
        let gen = Self::inode_generation(ino_bytes);
        let metadata_sectors = self.sb.sectors_per_cluster();
        let mut extents = Self::inline_extents(i_block, &hdr)?;
        if Self::extent_vec_contains(&extents, logical) {
            // A coupled directory publication requires a genuinely new map;
            // an unwritten existing extent must not swallow its metadata.
            return if prepared.is_empty() { Ok(logical) } else { Err(MountError::BadBlock) };
        }
        let hint_group = Self::extent_hint_group(self, &extents, logical);
        let prev_i_blocks = inode::i_blocks(ino_bytes, &self.sb)?;
        // Charge the DATA block before allocating it, exactly as Linux
        // block allocation charges quota ahead of handing out the block.
        // Whether the inline root ALSO needs an
        // external leaf block is not knowable yet: an appended block that is
        // physically contiguous with an existing extent merges into it and
        // leaves the entry count unchanged, so the promotion is decided below
        // from the real post-insert count, never predicted from `len() + 1`.
        let data_charged = prev_i_blocks.checked_add(data_sectors).ok_or(MountError::BadBlock)?;
        self.account_i_blocks_delta64(ino, prev_i_blocks, data_charged)?;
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
            // Preallocated: no data write; reads serve zeros via is_unwritten().
            Self::extent_for_unwritten(logical, phys, 1)
        } else {
            // defer_data: map the WRITTEN extent now, caller writes the block
            // content later coalesced with adjacent blocks (phys IS the final
            // location; written before the batch commit → data=ordered).
            if !defer_data {
                if let Err(e) = self.write_new_extent_block(ino_bytes, phys, data) {
                    return Err(self.rollback_insert_charge(ino, prev_i_blocks, data_charged, &[], e));
                }
            }
            Self::extent_for(logical, phys)
        };
        if let Err(e) = Self::insert_extent_record(&mut extents, new_extent) {
            return Err(self.rollback_insert_charge(ino, prev_i_blocks, data_charged, &[], e));
        }

        let mut leaf_lba = None;
        let mut path = prepared;
        let mut extra_meta_sectors = 0;
        if extents.len() <= 4 {
            Self::write_inline_extents(i_block, hdr, &extents);
        } else {
            let leaf_max = crate::csum::extent_block_max(&self.sb, bs);
            if extents.len() > leaf_max as usize {
                return Err(self.rollback_insert_charge(ino, prev_i_blocks, data_charged, &[], MountError::ExtentTreeFull));
            }
            extra_meta_sectors = metadata_sectors;
            let charged_i_blocks = data_charged.checked_add(metadata_sectors).ok_or(MountError::BadBlock)?;
            if let Err(e) = self.account_i_blocks_delta64(ino, data_charged, charged_i_blocks) {
                return Err(self.rollback_insert_charge(ino, prev_i_blocks, data_charged, &[], e));
            }
            let lba = match self.alloc_block_nofail(hint_group) {
                Ok(lba) => lba,
                Err(e) => {
                    return Err(self.rollback_insert_charge(ino, prev_i_blocks, charged_i_blocks, &[], e));
                }
            };
            leaf_lba = Some(lba);
            let mut leaf_buf = alloc::vec![0u8; bs];
            let leaf_hdr = inode::ExtentHeader {
                magic: inode::EXT4_EXT_MAGIC,
                entries: extents.len() as u16,
                max: leaf_max,
                depth: 0,
                generation: 0,
            };
            Self::write_slice_extents(&mut leaf_buf, leaf_hdr, &extents);
            if let Err(e) = self.stage_extent_block(&mut path, ino, gen, lba, leaf_buf) {
                return Err(self.rollback_insert_charge(ino, prev_i_blocks, charged_i_blocks, &[lba], e));
            }
            for b in i_block.iter_mut() { *b = 0; }
            let root_hdr = inode::ExtentHeader {
                magic: inode::EXT4_EXT_MAGIC,
                entries: 1,
                max: 4,
                depth: 1,
                generation: 0,
            };
            inode::write_extent_header(i_block, &root_hdr);
            let idx0 = inode::ExtentIdx {
                block: extents[0].block,
                leaf_lo: (lba & 0xFFFF_FFFF) as u32,
                leaf_hi: (lba >> 32) as u16,
                _unused: 0,
            };
            inode::write_extent_idx(i_block, 0, &idx0);
        }
        if let Err(e) = self.persist_inode_after_append(ino, ino_bytes, ino_byte_off, i_block,
            new_size, data_charged.checked_add(extra_meta_sectors).ok_or(MountError::BadBlock)?, path, None) {
            if let Some(lba) = leaf_lba { let _ = self.free_unpublished_blocks(&[lba]); }
            return Err(e);
        }
        *data_block = None;
        Ok(logical)
    }

}
