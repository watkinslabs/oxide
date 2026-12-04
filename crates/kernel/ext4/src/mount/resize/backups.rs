use alloc::vec::Vec;

use crate::{Mount, MountError};
use super::{NewGroupPlan, update_new_group_superblock, update_superblock_geometry};

const RESIZE_INO: u32 = 7;
const INODE_BLOCK_PTRS: usize = 0x28;
const DOUBLE_INDIRECT_INDEX: usize = 13;
const SB_OFF_BLOCK_GROUP_NR: usize = 0x5A;

pub(super) struct ResizeCopy { pub(super) offset: u64, pub(super) data: Vec<u8> }
pub(super) struct ResizeCopies {
    pub(super) blocks: Vec<ResizeCopy>,
    pub(super) consume_reserved: bool,
}

impl Mount {
    pub(super) fn prepare_extension_copies(&self, target: u64, added_free: u64,
        descriptor_block: u32, descriptor_data: &[u8]) -> Result<Vec<ResizeCopy>, MountError>
    {
        let mut selected = self.read_meta_byte_range(
            self.superblock_offset(), crate::superblock::SUPERBLOCK_LEN)?;
        update_superblock_geometry(&mut selected, target, added_free, &self.sb)?;
        let block_size = u64::from(self.sb.block_size);
        let mut blocks = Vec::new();
        for group in 1..self.group_count() {
            if !self.sb.group_has_super(group) { continue; }
            let first = u64::from(self.sb.first_data_block)
                + u64::from(group) * u64::from(self.sb.blocks_per_group);
            let mut superblock = selected.clone();
            superblock[SB_OFF_BLOCK_GROUP_NR..SB_OFF_BLOCK_GROUP_NR + 2]
                .copy_from_slice(&(group as u16).to_le_bytes());
            crate::csum::stamp_superblock_csum(&self.sb, &mut superblock);
            blocks.push(ResizeCopy { offset: first * block_size, data: superblock });
        }
        let meta = self.sb.feature_incompat & crate::superblock::INCOMPAT_META_BG != 0;
        if !meta || descriptor_block < self.sb.first_meta_bg {
            for group in 1..self.group_count() {
                if !self.sb.group_has_super(group) { continue; }
                let first = u64::from(self.sb.first_data_block)
                    + u64::from(group) * u64::from(self.sb.blocks_per_group);
                blocks.push(ResizeCopy { offset: (first + 1 + u64::from(descriptor_block))
                    * block_size, data: descriptor_data.to_vec() });
            }
        } else {
            let per_block = self.sb.block_size / u32::from(self.sb.desc_size);
            let first_group = descriptor_block * per_block;
            for group in [first_group + 1, first_group + per_block - 1] {
                if group >= self.group_count() { continue; }
                let first = u64::from(self.sb.first_data_block)
                    + u64::from(group) * u64::from(self.sb.blocks_per_group);
                blocks.push(ResizeCopy { offset: (first
                    + u64::from(self.sb.group_has_super(group))) * block_size,
                    data: descriptor_data.to_vec() });
            }
        }
        Ok(blocks)
    }

    pub(super) fn prepare_resize_copies(&self, plan: NewGroupPlan, descriptors: &[u8])
        -> Result<ResizeCopies, MountError>
    {
        let bs = self.sb.block_size as usize;
        let dsize = usize::from(self.sb.desc_size);
        let old_len = plan.gdt_len.checked_sub(dsize).ok_or(MountError::BadBlock)?;
        let old_gdt_blocks = old_len.div_ceil(bs);
        let new_gdt_blocks = plan.gdt_len.div_ceil(bs);
        let meta = self.sb.feature_incompat & crate::superblock::INCOMPAT_META_BG != 0;
        let consume_reserved = new_gdt_blocks > old_gdt_blocks && !meta;
        let mut blocks = Vec::new();
        let backups: Vec<u32> = (1..=plan.group)
            .filter(|group| self.sb.group_has_super(*group)).collect();
        let existing: Vec<u32> = backups.iter().copied()
            .filter(|group| *group < plan.group).collect();

        if !meta && self.sb.reserved_gdt_blocks != 0 && (consume_reserved
            || self.sb.group_has_super(plan.group))
        {
            self.prepare_resize_inode(plan, old_gdt_blocks, consume_reserved,
                &existing, &mut blocks)?;
        }

        let mut selected = self.read_meta_byte_range(
            self.superblock_offset(), crate::superblock::SUPERBLOCK_LEN)?;
        update_new_group_superblock(&mut selected, &plan, &self.sb, consume_reserved)?;
        let block_size = u64::from(self.sb.block_size);
        for group in backups {
            let first = u64::from(self.sb.first_data_block)
                + u64::from(group) * u64::from(self.sb.blocks_per_group);
            let mut superblock = selected.clone();
            superblock[SB_OFF_BLOCK_GROUP_NR..SB_OFF_BLOCK_GROUP_NR + 2]
                .copy_from_slice(&(group as u16).to_le_bytes());
            crate::csum::stamp_superblock_csum(&self.sb, &mut superblock);
            blocks.push(ResizeCopy { offset: first * block_size, data: superblock });
            if meta { continue; }
            for index in 0..new_gdt_blocks {
                let mut data = alloc::vec![0u8; bs];
                let lo = index * bs;
                let hi = core::cmp::min(lo + bs, descriptors.len());
                if lo < hi { data[..hi - lo].copy_from_slice(&descriptors[lo..hi]); }
                blocks.push(ResizeCopy {
                    offset: (first + 1 + index as u64) * block_size, data });
            }
            if group == plan.group {
                for index in new_gdt_blocks..new_gdt_blocks
                    + usize::from(self.sb.reserved_gdt_blocks) - usize::from(consume_reserved)
                {
                    blocks.push(ResizeCopy { offset: (first + 1 + index as u64) * block_size,
                        data: alloc::vec![0u8; bs] });
                }
            }
        }
        if meta {
            self.prepare_meta_gdt_copies(plan, descriptors, new_gdt_blocks, &mut blocks)?;
        }
        Ok(ResizeCopies { blocks, consume_reserved })
    }

    fn prepare_meta_gdt_copies(&self, plan: NewGroupPlan, descriptors: &[u8],
        gdt_blocks: usize, blocks: &mut Vec<ResizeCopy>) -> Result<(), MountError>
    {
        let bs = self.sb.block_size as usize;
        let block_size = u64::from(self.sb.block_size);
        let per_block = self.sb.block_size / u32::from(self.sb.desc_size);
        if per_block == 0 { return Err(MountError::BadBlock); }
        for index in 0..gdt_blocks {
            let mut data = alloc::vec![0u8; bs];
            let lo = index * bs;
            let hi = core::cmp::min(lo + bs, descriptors.len());
            if lo < hi { data[..hi - lo].copy_from_slice(&descriptors[lo..hi]); }
            if index < self.sb.first_meta_bg as usize {
                for group in 1..=plan.group {
                    if !self.sb.group_has_super(group) { continue; }
                    let first = u64::from(self.sb.first_data_block)
                        + u64::from(group) * u64::from(self.sb.blocks_per_group);
                    blocks.push(ResizeCopy { offset: (first + 1 + index as u64) * block_size,
                        data: data.clone() });
                }
                continue;
            }
            let first_group = index as u32 * per_block;
            let last_group = first_group + per_block - 1;
            for group in [first_group + 1, last_group] {
                if group > plan.group { continue; }
                let first = u64::from(self.sb.first_data_block)
                    + u64::from(group) * u64::from(self.sb.blocks_per_group);
                let offset = first + u64::from(self.sb.group_has_super(group));
                blocks.push(ResizeCopy { offset: offset * block_size, data: data.clone() });
            }
        }
        Ok(())
    }

    fn prepare_resize_inode(&self, plan: NewGroupPlan, old_gdt_blocks: usize,
        consume_reserved: bool, existing: &[u32], blocks: &mut Vec<ResizeCopy>)
        -> Result<(), MountError>
    {
        if !self.sb.has_resize_inode() { return Err(MountError::UnsupportedFeature); }
        let bs = self.sb.block_size as usize;
        let block_size = u64::from(self.sb.block_size);
        let (mut inode, inode_offset) = self.read_inode_bytes(RESIZE_INO)?;
        let pointer = INODE_BLOCK_PTRS + DOUBLE_INDIRECT_INDEX * 4;
        let dind_lba = u64::from(u32::from_le_bytes(
            inode[pointer..pointer + 4].try_into().unwrap()));
        if dind_lba == 0 { return Err(MountError::BadBlock); }
        let mut dind = self.read_meta_byte_range(dind_lba * block_size, bs)?;
        let sb_lba = self.superblock_offset() / block_size;
        let addr_per_block = bs / 4;
        let old_sectors = crate::inode::i_blocks(&inode, &self.sb)?;
        let mut sector_delta = 0i64;

        if consume_reserved {
            let entry = old_gdt_blocks % addr_per_block;
            let primary_lba = sb_lba + 1 + old_gdt_blocks as u64;
            if u64::from(u32::from_le_bytes(dind[entry * 4..entry * 4 + 4]
                .try_into().unwrap())) != primary_lba { return Err(MountError::BadBlock); }
            let primary = self.read_meta_byte_range(primary_lba * block_size, bs)?;
            verify_backup_list(&primary, primary_lba, existing, &self.sb)?;
            dind[entry * 4..entry * 4 + 4].copy_from_slice(&0u32.to_le_bytes());
            sector_delta -= (existing.len() as i64 + 1) * i64::from(self.sb.block_size / 512);
        } else if self.sb.group_has_super(plan.group) {
            let reserved = usize::from(self.sb.reserved_gdt_blocks);
            for index in 0..reserved {
                let primary_lba = sb_lba + 1 + old_gdt_blocks as u64 + index as u64;
                let mut primary = self.read_meta_byte_range(primary_lba * block_size, bs)?;
                verify_backup_list(&primary, primary_lba, existing, &self.sb)?;
                let entry = existing.len() * 4;
                let backup_lba = u64::from(plan.group) * u64::from(self.sb.blocks_per_group)
                    + primary_lba;
                let backup = u32::try_from(backup_lba).map_err(|_| MountError::BadBlock)?;
                primary[entry..entry + 4].copy_from_slice(&backup.to_le_bytes());
                blocks.push(ResizeCopy { offset: primary_lba * block_size, data: primary });
            }
            sector_delta += reserved as i64 * i64::from(self.sb.block_size / 512);
        }
        let sectors = old_sectors.checked_add_signed(sector_delta).ok_or(MountError::BadBlock)?;
        crate::inode::set_i_blocks(&mut inode, &self.sb, sectors)?;
        crate::csum::stamp_inode_csum(&self.sb, RESIZE_INO, &mut inode);
        blocks.push(ResizeCopy { offset: dind_lba * block_size, data: dind });
        blocks.push(ResizeCopy { offset: inode_offset, data: inode });
        Ok(())
    }
}

fn verify_backup_list(bytes: &[u8], primary_lba: u64, groups: &[u32],
    sb: &crate::Superblock) -> Result<(), MountError>
{
    if groups.len().checked_mul(4).is_none_or(|len| len > bytes.len()) {
        return Err(MountError::BadBlock);
    }
    for (index, group) in groups.iter().enumerate() {
        let stored = u64::from(u32::from_le_bytes(
            bytes[index * 4..index * 4 + 4].try_into().unwrap()));
        let expected = u64::from(*group) * u64::from(sb.blocks_per_group) + primary_lba;
        if stored != expected { return Err(MountError::BadBlock); }
    }
    Ok(())
}
