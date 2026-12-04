use crate::{gdt, MountError};
use crate::mount::Mount;
use crate::superblock::{SB_OFF_BLOCKS_HI, SB_OFF_BLOCKS_LO, SB_OFF_FREE_BLOCKS_HI,
    SB_OFF_FREE_BLOCKS_LO, SB_OFF_FREE_INODES, SB_OFF_INODES_COUNT, SB_OFF_R_BLOCKS_HI,
    SB_OFF_R_BLOCKS_LO, SUPERBLOCK_LEN};

#[path = "resize/automatic.rs"]
mod automatic;
#[path = "resize/backups.rs"]
mod backups;

fn resize_admission_decision(reserved_gdt: u16, compat: u32, primary: bool,
    state: u16, bigalloc: bool, reject_bigalloc: bool) -> Result<(), vfs::VfsError>
{
    use crate::superblock::{COMPAT_RESIZE_INODE, COMPAT_SPARSE_SUPER2, EXT4_ERROR_FS};
    if reserved_gdt != 0 && compat & COMPAT_RESIZE_INODE == 0 { return Err(vfs::VfsError::Euclean); }
    if !primary || state & EXT4_ERROR_FS != 0 { return Err(vfs::VfsError::Eperm); }
    if compat & COMPAT_SPARSE_SUPER2 != 0 || reject_bigalloc && bigalloc {
        return Err(vfs::VfsError::Eopnotsupp);
    }
    Ok(())
}

struct ResizeGuard<'a> { mount: &'a Mount, release: bool }

impl Drop for ResizeGuard<'_> {
    fn drop(&mut self) {
        if self.release {
            self.mount.resize_owner.store(0, core::sync::atomic::Ordering::Release);
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) struct NewGroupPlan {
    pub(super) group: u32,
    pub(super) start: u64,
    pub(super) end: u64,
    pub(super) block_bitmap: u64,
    pub(super) inode_bitmap: u64,
    pub(super) inode_table: u64,
    pub(super) inode_table_blocks: u32,
    pub(super) blocks_count: u32,
    pub(super) free_blocks_count: u32,
    pub(super) reserved_blocks: u16,
    pub(super) gdt_len: usize,
}

impl Mount {
    /// Validate online-resize admission from the canonical live superblock image. # C: O(1)
    fn resize_admission(&self, reject_bigalloc: bool) -> Result<(), vfs::VfsError> {
        use crate::superblock::{SB_OFF_FEATURE_COMPAT, SB_OFF_RESERVED_GDT_BLOCKS, SB_OFF_STATE,
            SUPERBLOCK_OFFSET};
        let bytes = self.read_meta_byte_range(self.superblock_offset(), SUPERBLOCK_LEN)
            .map_err(|_| vfs::VfsError::Eio)?;
        let reserved = u16::from_le_bytes(bytes[SB_OFF_RESERVED_GDT_BLOCKS..
            SB_OFF_RESERVED_GDT_BLOCKS + 2].try_into().unwrap());
        let compat = u32::from_le_bytes(bytes[SB_OFF_FEATURE_COMPAT..
            SB_OFF_FEATURE_COMPAT + 4].try_into().unwrap());
        let state = u16::from_le_bytes(bytes[SB_OFF_STATE..SB_OFF_STATE + 2].try_into().unwrap());
        resize_admission_decision(reserved, compat,
            self.superblock_offset() == SUPERBLOCK_OFFSET, state,
            self.sb.has_bigalloc(), reject_bigalloc)
    }

    /// Admit one ioctl resize owner until the matching end command. # C: O(1)
    pub(crate) fn resize_begin(&self, reject_bigalloc: bool) -> Result<(), vfs::VfsError> {
        self.resize_admission(reject_bigalloc)?;
        let owner = crate::mount::ctx_id();
        self.resize_owner.compare_exchange(0, owner, core::sync::atomic::Ordering::AcqRel,
            core::sync::atomic::Ordering::Acquire).map(|_| ()).map_err(|_| vfs::VfsError::Ebusy)
    }

    /// Release the ioctl resize owner held by this execution context. # C: O(1)
    pub(crate) fn resize_end(&self) {
        let owner = crate::mount::ctx_id();
        let _ = self.resize_owner.compare_exchange(owner, 0, core::sync::atomic::Ordering::AcqRel,
            core::sync::atomic::Ordering::Acquire);
    }

    fn resize_operation(&self) -> Result<ResizeGuard<'_>, MountError> {
        let owner = crate::mount::ctx_id();
        if self.resize_owner.load(core::sync::atomic::Ordering::Acquire) == owner {
            return Ok(ResizeGuard { mount: self, release: false });
        }
        self.resize_owner.compare_exchange(0, owner, core::sync::atomic::Ordering::AcqRel,
            core::sync::atomic::Ordering::Acquire)
            .map(|_| ResizeGuard { mount: self, release: true })
            .map_err(|_| MountError::ResizeBusy)
    }

    /// Add exactly the next block group from a validated native resize record.
    /// # C: O(group metadata blocks + descriptor table)
    pub fn group_add(&self, input: vfs::Ext4NewGroupInput) -> Result<(), MountError> {
        if self.dev.is_read_only() { return Err(MountError::ReadOnly); }
        let _resize = self.resize_operation()?;
        // SAFETY: resize ioctl execution is sleepable process context.
        let _control = unsafe { self.ioctl_control.lock() };
        self.group_add_locked(input)
    }

    fn group_add_locked(&self, input: vfs::Ext4NewGroupInput) -> Result<(), MountError> {
        let plan = self.plan_new_group(input)?;
        let bs = self.sb.block_size as usize;
        let gdt_blocks = plan.gdt_len.div_ceil(bs);
        let backups = (1..=plan.group).filter(|group| self.sb.group_has_super(*group)).count();
        let reserve = usize::from(self.sb.group_has_super(plan.group))
            * usize::from(self.sb.reserved_gdt_blocks);
        let owners = if self.sb.reserved_gdt_blocks == 0 { 0 }
            else { usize::from(self.sb.reserved_gdt_blocks) + 2 };
        let credits = plan.inode_table_blocks as usize + 4
            + backups * (gdt_blocks + 1) + reserve + owners;
        self.run_journaled(crate::JournalCredits::new(credits, 0),
            |mount| mount.publish_new_group(plan))
    }

    fn publish_new_group(&self, plan: NewGroupPlan) -> Result<(), MountError> {
        let group_lock = self.group_lock(plan.group);
        // SAFETY: allocation-group ownership precedes the descriptor owner.
        let _group = unsafe { group_lock.lock() };
        // SAFETY: no spinlock is held; GDT ownership follows the group owner.
        let _gdt = unsafe { self.gdt_lock.lock() };
        let mut descriptors = self.read_gdt_bytes()?;
        descriptors.resize(plan.gdt_len, 0);
        let descriptor = gdt::GroupDesc { block_bitmap: plan.block_bitmap,
            inode_bitmap: plan.inode_bitmap, inode_table: plan.inode_table,
            free_clusters_count: plan.free_blocks_count,
            free_inodes_count: self.sb.inodes_per_group, used_dirs_count: 0 };
        gdt::write_new_descriptor(&mut descriptors, plan.group, &self.sb, &descriptor,
            gdt::EXT4_BG_INODE_ZEROED, self.sb.inodes_per_group)?;

        let mut target_format = self.sb;
        target_format.blocks_count_lo = plan.end as u32;
        target_format.blocks_count_hi = (plan.end >> 32) as u32;
        target_format.inodes_count = target_format.inodes_count
            .checked_add(self.sb.inodes_per_group).ok_or(MountError::BadBlock)?;
        let block_bitmap = crate::balloc::init_block_bitmap_for_group(
            &target_format, &descriptors, plan.group)?;
        let mut inode_bitmap = alloc::vec![0u8; self.sb.block_size as usize];
        for bit in self.sb.inodes_per_group as usize..inode_bitmap.len() * 8 {
            inode_bitmap[bit >> 3] |= 1u8 << (bit & 7);
        }
        crate::csum::set_block_bitmap_csum(&self.sb, &mut descriptors, plan.group, &block_bitmap);
        crate::csum::set_inode_bitmap_csum(&self.sb, &mut descriptors, plan.group, &inode_bitmap);
        crate::csum::stamp_group_desc_csum(&self.sb, &mut descriptors, plan.group);

        let bs = self.sb.block_size as usize;
        let desc_per_block = bs / usize::from(self.sb.desc_size);
        let desc_block = plan.group as usize / desc_per_block;
        let desc_in_block = plan.group as usize % desc_per_block;
        let descriptor_offset = self.gdt_block_byte_offset(desc_block as u32);
        let old_gdt_len = plan.gdt_len - usize::from(self.sb.desc_size);
        let old_gdt_blocks = old_gdt_len.div_ceil(bs);
        let mut descriptor_block = if desc_block >= old_gdt_blocks {
            alloc::vec![0u8; bs]
        } else { self.read_meta_byte_range(descriptor_offset, bs)? };
        let desc_off = desc_in_block * usize::from(self.sb.desc_size);
        let table_off = plan.group as usize * usize::from(self.sb.desc_size);
        descriptor_block[desc_off..desc_off + usize::from(self.sb.desc_size)]
            .copy_from_slice(&descriptors[table_off..table_off + usize::from(self.sb.desc_size)]);

        let block_bitmap_offset = plan.block_bitmap * u64::from(self.sb.block_size);
        let inode_bitmap_offset = plan.inode_bitmap * u64::from(self.sb.block_size);
        let table_offset = plan.inode_table * u64::from(self.sb.block_size);
        let zero_table_block = alloc::vec![0u8; bs];
        let mut ranges = alloc::vec![(block_bitmap_offset, bs), (inode_bitmap_offset, bs)];
        let mut seeds: alloc::vec::Vec<(u64, &[u8])> = alloc::vec![
            (block_bitmap_offset, block_bitmap.as_slice()),
            (inode_bitmap_offset, inode_bitmap.as_slice())];
        for block in 0..plan.inode_table_blocks {
            let offset = table_offset + u64::from(block) * u64::from(self.sb.block_size);
            ranges.push((offset, bs));
            seeds.push((offset, zero_table_block.as_slice()));
        }
        let descriptor_index = ranges.len();
        ranges.push((descriptor_offset, bs));
        seeds.push((descriptor_offset, descriptor_block.as_slice()));
        let copies = self.prepare_resize_copies(plan, &descriptors)?;
        let copies_index = ranges.len();
        for copy in &copies.blocks {
            ranges.push((copy.offset, copy.data.len()));
            if copy.offset % u64::from(self.sb.block_size) == 0 && copy.data.len() == bs {
                seeds.push((copy.offset, copy.data.as_slice()));
            }
        }
        let superblock_index = ranges.len();
        ranges.push((self.superblock_offset(), SUPERBLOCK_LEN));
        self.metadata_modify_ranges_seeded_resize(&ranges, &seeds, plan.end, plan.gdt_len,
            |index, slot| {
                if index == superblock_index {
                    update_new_group_superblock(slot, &plan, &self.sb, copies.consume_reserved)
                } else if index >= copies_index {
                    let copy = &copies.blocks[index - copies_index];
                    if copy.data.len() != bs { slot.copy_from_slice(&copy.data); }
                    Ok(())
                } else if index <= descriptor_index { Ok(()) }
                else { Err(MountError::BadBlock) }
            })?;
        self.invalidate_group_summaries([plan.group]);
        Ok(())
    }

    fn plan_new_group(&self, input: vfs::Ext4NewGroupInput)
        -> Result<NewGroupPlan, MountError>
    {
        if self.sb.has_bigalloc() || self.sb.has_sparse_super2() {
            return Err(MountError::UnsupportedFeature);
        }
        if self.superblock_offset() != crate::superblock::SUPERBLOCK_OFFSET {
            return Err(MountError::UnsupportedFeature);
        }
        let start = self.blocks_count();
        let group = self.group_count();
        if input.group != group || self.sb.blocks_per_group == 0
            || start.checked_sub(u64::from(self.sb.first_data_block))
                .is_none_or(|blocks| blocks % u64::from(self.sb.blocks_per_group) != 0)
            || input.blocks_count == 0 || input.blocks_count > self.sb.blocks_per_group
            || input.reserved_blocks > (input.blocks_count / 5) as u16
        {
            return Err(MountError::BadBlock);
        }
        let end = start.checked_add(u64::from(input.blocks_count)).ok_or(MountError::BadBlock)?;
        let target_bytes = end.checked_mul(u64::from(self.sb.block_size))
            .ok_or(MountError::BadBlock)?;
        let device_bytes = self.dev.capacity_blocks().checked_mul(u64::from(self.dev.block_size()))
            .ok_or(MountError::BadBlock)?;
        if target_bytes > device_bytes { return Err(MountError::BadBlock); }

        let dsize = usize::from(gdt::desc_size_for(&self.sb));
        let old_gdt_len = self.state.lock().gdt_len;
        let gdt_len = (group as usize + 1).checked_mul(dsize).ok_or(MountError::BadBlock)?;
        let bs = self.sb.block_size as usize;
        let old_gdt_blocks = old_gdt_len.div_ceil(bs);
        let new_gdt_blocks = gdt_len.div_ceil(bs);
        if new_gdt_blocks > old_gdt_blocks
            && self.sb.feature_incompat & crate::superblock::INCOMPAT_META_BG == 0
            && (!self.sb.has_sparse_super() || !self.sb.has_resize_inode()
                || self.sb.reserved_gdt_blocks == 0)
        {
            return Err(MountError::UnsupportedFeature);
        }
        let overhead = self.new_group_overhead(group, old_gdt_blocks as u32)
            .ok_or(MountError::BadBlock)?;
        let inode_table_blocks = u64::from(self.sb.inodes_per_group)
            .checked_mul(u64::from(self.sb.inode_size)).ok_or(MountError::BadBlock)?
            .div_ceil(u64::from(self.sb.block_size));
        let metadata_blocks = u64::from(overhead).checked_add(2)
            .and_then(|n| n.checked_add(inode_table_blocks)).ok_or(MountError::BadBlock)?;
        let free_blocks_count = u64::from(input.blocks_count).checked_sub(metadata_blocks)
            .and_then(|n| u32::try_from(n).ok()).ok_or(MountError::BadBlock)?;
        let meta_end = start.checked_add(u64::from(overhead)).ok_or(MountError::BadBlock)?;
        let inode_table_end = input.inode_table.checked_add(inode_table_blocks)
            .ok_or(MountError::BadBlock)?;
        let in_group = |block: u64| block >= start && block < end;
        let in_overhead = |block: u64| block >= start && block < meta_end;
        if !in_group(input.block_bitmap) || !in_group(input.inode_bitmap)
            || !in_group(input.inode_table) || inode_table_end <= input.inode_table
            || inode_table_end > end || input.block_bitmap == input.inode_bitmap
            || (input.block_bitmap >= input.inode_table && input.block_bitmap < inode_table_end)
            || (input.inode_bitmap >= input.inode_table && input.inode_bitmap < inode_table_end)
            || in_overhead(input.block_bitmap) || in_overhead(input.inode_bitmap)
            || in_overhead(input.inode_table) || in_overhead(inode_table_end - 1)
        {
            return Err(MountError::BadBlock);
        }
        Ok(NewGroupPlan { group, start, end, block_bitmap: input.block_bitmap,
            inode_bitmap: input.inode_bitmap, inode_table: input.inode_table,
            inode_table_blocks: inode_table_blocks as u32, blocks_count: input.blocks_count,
            free_blocks_count, reserved_blocks: input.reserved_blocks, gdt_len })
    }

    fn new_group_overhead(&self, group: u32, gdt_blocks: u32) -> Option<u32> {
        let per_block = self.sb.block_size / u32::from(self.sb.desc_size);
        if per_block == 0 { return None; }
        let meta_group = group / per_block;
        let has_super = self.sb.group_has_super(group);
        let descriptor_blocks = if self.sb.feature_incompat & crate::superblock::INCOMPAT_META_BG == 0
            || meta_group < self.sb.first_meta_bg
        {
            if !has_super { 0 } else if self.sb.feature_incompat & crate::superblock::INCOMPAT_META_BG != 0 {
                self.sb.first_meta_bg
            } else { gdt_blocks }
        } else {
            let position = group % per_block;
            u32::from(position <= 1 || position == per_block - 1)
        };
        descriptor_blocks.checked_add(if has_super {
            1 + u32::from(self.sb.reserved_gdt_blocks)
        } else { 0 })
    }

    /// Extend the existing final block group without creating a new group.
    /// The bitmap, descriptor, and selected superblock publish as one journal
    /// transaction; canonical metadata buffers remain the sole live owner.
    /// # C: O(block size + GDT blocks)
    pub fn group_extend(&self, target_blocks: u64) -> Result<(), MountError> {
        if self.dev.is_read_only() { return Err(MountError::ReadOnly); }
        if self.sb.has_bigalloc() { return Err(MountError::UnsupportedFeature); }
        let _resize = self.resize_operation()?;
        // SAFETY: resize ioctl execution is sleepable process context.
        let _control = unsafe { self.ioctl_control.lock() };
        self.group_extend_locked(target_blocks)
    }

    fn group_extend_locked(&self, target_blocks: u64) -> Result<(), MountError> {
        let old_blocks = self.blocks_count();
        if target_blocks == 0 || target_blocks == old_blocks { return Ok(()); }
        if target_blocks < old_blocks { return Err(MountError::BadBlock); }
        let groups = self.group_count();
        let group = groups.checked_sub(1).ok_or(MountError::BadBlock)?;
        let first = u64::from(self.sb.first_data_block)
            .checked_add(u64::from(group) * u64::from(self.sb.blocks_per_group))
            .ok_or(MountError::BadBlock)?;
        let end = first.checked_add(u64::from(self.sb.blocks_per_group))
            .ok_or(MountError::BadBlock)?;
        if old_blocks < first || target_blocks > end { return Err(MountError::BadBlock); }
        let device_bytes = self.dev.capacity_blocks()
            .checked_mul(u64::from(self.dev.block_size())).ok_or(MountError::BadBlock)?;
        let target_bytes = target_blocks.checked_mul(u64::from(self.sb.block_size))
            .ok_or(MountError::BadBlock)?;
        if target_bytes > device_bytes { return Err(MountError::BadBlock); }

        self.run_journaled(crate::JournalCredits::new(3, 0), |mount| {
            mount.publish_group_extension(group, first, old_blocks, target_blocks)
        })
    }

    fn publish_group_extension(&self, group: u32, first: u64, old_blocks: u64,
        target_blocks: u64) -> Result<(), MountError>
    {
        let group_lock = self.group_lock(group);
        // SAFETY: allocation-group ownership precedes the descriptor owner.
        let _group = unsafe { group_lock.lock() };
        // SAFETY: no spinlock is held; GDT ownership follows the group owner.
        let _gdt = unsafe { self.gdt_lock.lock() };
        let mut descriptors = self.read_gdt_bytes()?;
        let mut descriptor = gdt::parse_descriptor(&descriptors, group, &self.sb)?;
        let bitmap_offset = descriptor.block_bitmap * u64::from(self.sb.block_size);
        let mut bitmap = if gdt::block_uninit(&descriptors, group, &self.sb) {
            crate::balloc::init_block_bitmap_for_group(&self.sb, &descriptors, group)?
        } else {
            let bytes = self.read_meta_byte_range(bitmap_offset, self.sb.block_size as usize)?;
            if !crate::csum::verify_block_bitmap_csum_at(
                &self.sb, &descriptors, group, &bytes) { return Err(MountError::BadChecksum); }
            bytes
        };
        let first_bit = u32::try_from(old_blocks.checked_sub(first).ok_or(MountError::BadBlock)?)
            .map_err(|_| MountError::BadBlock)?;
        let added = u32::try_from(target_blocks.checked_sub(old_blocks).ok_or(MountError::BadBlock)?)
            .map_err(|_| MountError::BadBlock)?;
        for bit in first_bit..first_bit.checked_add(added).ok_or(MountError::BadBlock)? {
            let byte = bitmap.get_mut(bit as usize >> 3).ok_or(MountError::BadBlock)?;
            let mask = 1u8 << (bit & 7);
            if *byte & mask == 0 { return Err(MountError::BadBlock); }
            *byte &= !mask;
        }
        descriptor.free_clusters_count = descriptor.free_clusters_count.checked_add(added)
            .ok_or(MountError::BadBlock)?;
        gdt::write_descriptor_counters(&mut descriptors, group, &self.sb, &descriptor)?;
        crate::csum::set_block_bitmap_csum(&self.sb, &mut descriptors, group, &bitmap);
        crate::csum::stamp_group_desc_csum(&self.sb, &mut descriptors, group);

        let bs = self.sb.block_size as usize;
        let descriptor_block = group as usize * gdt::desc_size_for(&self.sb) as usize / bs;
        let descriptor_offset = self.gdt_block_byte_offset(descriptor_block as u32);
        let descriptor_bytes = &descriptors[descriptor_block * bs..
            ((descriptor_block + 1) * bs).min(descriptors.len())];
        let copies = self.prepare_extension_copies(
            target_blocks, u64::from(added), descriptor_block as u32, descriptor_bytes)?;
        let mut ranges = alloc::vec![(bitmap_offset, bitmap.len()),
            (descriptor_offset, descriptor_bytes.len())];
        let mut seeds: alloc::vec::Vec<(u64, &[u8])> = alloc::vec![
            (bitmap_offset, bitmap.as_slice()), (descriptor_offset, descriptor_bytes)];
        let copies_index = ranges.len();
        for copy in &copies {
            ranges.push((copy.offset, copy.data.len()));
            if copy.offset % u64::from(self.sb.block_size) == 0 && copy.data.len() == bs {
                seeds.push((copy.offset, copy.data.as_slice()));
            }
        }
        let superblock_index = ranges.len();
        ranges.push((self.superblock_offset(), SUPERBLOCK_LEN));
        self.metadata_modify_ranges_seeded(&ranges, &seeds, |index, slot| match index {
            0 => { if bitmap.len() != bs { slot.copy_from_slice(&bitmap); } Ok(()) }
            1 => { if descriptor_bytes.len() != bs { slot.copy_from_slice(descriptor_bytes); } Ok(()) }
            _ if index == superblock_index =>
                update_superblock_geometry(slot, target_blocks, u64::from(added), &self.sb),
            _ if index >= copies_index => {
                let copy = &copies[index - copies_index];
                if copy.data.len() != bs { slot.copy_from_slice(&copy.data); }
                Ok(())
            }
            _ => Err(MountError::BadBlock),
        })?;
        self.invalidate_group_summaries([group]);
        Ok(())
    }
}

pub(super) fn update_superblock_geometry(bytes: &mut [u8], blocks: u64, added_free: u64,
    format: &crate::Superblock) -> Result<(), MountError>
{
    let free_lo = u32::from_le_bytes(bytes[SB_OFF_FREE_BLOCKS_LO..SB_OFF_FREE_BLOCKS_LO + 4]
        .try_into().unwrap());
    let free_hi = u32::from_le_bytes(bytes[SB_OFF_FREE_BLOCKS_HI..SB_OFF_FREE_BLOCKS_HI + 4]
        .try_into().unwrap());
    let free = (u64::from(free_lo) | u64::from(free_hi) << 32)
        .checked_add(added_free).ok_or(MountError::BadBlock)?;
    if free > blocks { return Err(MountError::BadBlock); }
    bytes[SB_OFF_BLOCKS_LO..SB_OFF_BLOCKS_LO + 4].copy_from_slice(&(blocks as u32).to_le_bytes());
    bytes[SB_OFF_BLOCKS_HI..SB_OFF_BLOCKS_HI + 4]
        .copy_from_slice(&((blocks >> 32) as u32).to_le_bytes());
    bytes[SB_OFF_FREE_BLOCKS_LO..SB_OFF_FREE_BLOCKS_LO + 4]
        .copy_from_slice(&(free as u32).to_le_bytes());
    bytes[SB_OFF_FREE_BLOCKS_HI..SB_OFF_FREE_BLOCKS_HI + 4]
        .copy_from_slice(&((free >> 32) as u32).to_le_bytes());
    crate::csum::stamp_superblock_csum(format, bytes);
    Ok(())
}

pub(super) fn update_new_group_superblock(bytes: &mut [u8], plan: &NewGroupPlan,
    format: &crate::Superblock, consume_reserved: bool) -> Result<(), MountError>
{
    let old_blocks = u64::from(u32::from_le_bytes(bytes[SB_OFF_BLOCKS_LO..SB_OFF_BLOCKS_LO + 4]
        .try_into().unwrap())) | u64::from(u32::from_le_bytes(
        bytes[SB_OFF_BLOCKS_HI..SB_OFF_BLOCKS_HI + 4].try_into().unwrap())) << 32;
    if old_blocks != plan.start { return Err(MountError::BadBlock); }
    let old_free = u64::from(u32::from_le_bytes(bytes[SB_OFF_FREE_BLOCKS_LO..SB_OFF_FREE_BLOCKS_LO + 4]
        .try_into().unwrap())) | u64::from(u32::from_le_bytes(
        bytes[SB_OFF_FREE_BLOCKS_HI..SB_OFF_FREE_BLOCKS_HI + 4].try_into().unwrap())) << 32;
    let free = old_free.checked_add(u64::from(plan.free_blocks_count)).ok_or(MountError::BadBlock)?;
    let inodes = u32::from_le_bytes(bytes[SB_OFF_INODES_COUNT..SB_OFF_INODES_COUNT + 4]
        .try_into().unwrap()).checked_add(format.inodes_per_group).ok_or(MountError::BadBlock)?;
    let free_inodes = u32::from_le_bytes(bytes[SB_OFF_FREE_INODES..SB_OFF_FREE_INODES + 4]
        .try_into().unwrap()).checked_add(format.inodes_per_group).ok_or(MountError::BadBlock)?;
    let old_reserved = u64::from(u32::from_le_bytes(bytes[SB_OFF_R_BLOCKS_LO..SB_OFF_R_BLOCKS_LO + 4]
        .try_into().unwrap())) | u64::from(u32::from_le_bytes(
        bytes[SB_OFF_R_BLOCKS_HI..SB_OFF_R_BLOCKS_HI + 4].try_into().unwrap())) << 32;
    let reserved = old_reserved.checked_mul(100).ok_or(MountError::BadBlock)? / old_blocks
        * u64::from(plan.blocks_count) / 100;
    let reserved = old_reserved.checked_add(reserved).ok_or(MountError::BadBlock)?;
    bytes[SB_OFF_BLOCKS_LO..SB_OFF_BLOCKS_LO + 4]
        .copy_from_slice(&(plan.end as u32).to_le_bytes());
    bytes[SB_OFF_BLOCKS_HI..SB_OFF_BLOCKS_HI + 4]
        .copy_from_slice(&((plan.end >> 32) as u32).to_le_bytes());
    bytes[SB_OFF_FREE_BLOCKS_LO..SB_OFF_FREE_BLOCKS_LO + 4]
        .copy_from_slice(&(free as u32).to_le_bytes());
    bytes[SB_OFF_FREE_BLOCKS_HI..SB_OFF_FREE_BLOCKS_HI + 4]
        .copy_from_slice(&((free >> 32) as u32).to_le_bytes());
    bytes[SB_OFF_INODES_COUNT..SB_OFF_INODES_COUNT + 4].copy_from_slice(&inodes.to_le_bytes());
    bytes[SB_OFF_FREE_INODES..SB_OFF_FREE_INODES + 4].copy_from_slice(&free_inodes.to_le_bytes());
    bytes[SB_OFF_R_BLOCKS_LO..SB_OFF_R_BLOCKS_LO + 4]
        .copy_from_slice(&(reserved as u32).to_le_bytes());
    bytes[SB_OFF_R_BLOCKS_HI..SB_OFF_R_BLOCKS_HI + 4]
        .copy_from_slice(&((reserved >> 32) as u32).to_le_bytes());
    if consume_reserved {
        let off = crate::superblock::SB_OFF_RESERVED_GDT_BLOCKS;
        let count = u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap())
            .checked_sub(1).ok_or(MountError::BadBlock)?;
        bytes[off..off + 2].copy_from_slice(&count.to_le_bytes());
    }
    crate::csum::stamp_superblock_csum(format, bytes);
    Ok(())
}

#[cfg(test)]
#[path = "resize/tests.rs"]
mod tests;
