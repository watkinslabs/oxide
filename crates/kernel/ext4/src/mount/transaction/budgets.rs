//! Temporary operation proofs; live credits remain owned by journal handles.
use alloc::collections::BTreeSet;
use crate::{JournalCredits, Mount, MountError};

/// Count filesystem blocks intersecting a byte range, with checked endpoints.
/// # C: O(1)
pub(crate) fn fs_blocks_for_bytes(block_size: u32, offset: u64, len: usize) -> Result<usize, MountError> {
    if len == 0 { return Ok(0); }
    let bs = u64::from(block_size);
    if bs == 0 { return Err(MountError::BadBlock); }
    let end = offset.checked_add(u64::try_from(len).map_err(|_| MountError::NoSpace)?)
        .ok_or(MountError::NoSpace)?;
    usize::try_from((end - 1) / bs - offset / bs + 1).map_err(|_| MountError::NoSpace)
}

pub(crate) struct CreditPlan<'a> {
    mount: &'a Mount,
    metadata: BTreeSet<u64>,
    unknown: usize,
    revokes: usize,
}

impl<'a> CreditPlan<'a> {
    /// # C: O(1)
    pub(crate) fn new(mount: &'a Mount) -> Self {
        Self { mount, metadata: BTreeSet::new(), unknown: 0, revokes: 0 }
    }
    /// # C: O(covered blocks × log planned homes)
    pub(crate) fn add_range(&mut self, offset: u64, len: usize) -> Result<(), MountError> {
        let blocks = fs_blocks_for_bytes(self.mount.sb.block_size, offset, len)?;
        let first = offset / u64::from(self.mount.sb.block_size);
        for index in 0..blocks { self.metadata.insert(first + index as u64); }
        Ok(())
    }
    /// # C: O(inode-table lookup + log planned homes)
    pub(crate) fn add_inode(&mut self, ino: u32) -> Result<(), MountError> {
        self.add_range(self.mount.inode_byte_offset(ino)?, self.mount.sb.inode_size as usize)
    }
    /// # C: O(groups × descriptor lookup + distinct bitmap homes)
    pub(crate) fn add_block_groups(&mut self, groups: impl IntoIterator<Item = u32>) -> Result<(), MountError> {
        let mut any = false;
        for group in groups {
            let descriptor = self.mount.group_desc(group)?;
            self.add_range(descriptor.block_bitmap * u64::from(self.mount.sb.block_size), self.mount.sb.block_size as usize)?;
            let logical = u64::from(group) * u64::from(self.mount.sb.desc_size);
            let block = u32::try_from(logical / u64::from(self.mount.sb.block_size)).map_err(|_| MountError::NoSpace)?;
            self.add_range(crate::mount::gdt_block_byte_offset_for(&self.mount.sb, block), self.mount.sb.block_size as usize)?;
            any = true;
        }
        if any { self.add_superblock()?; }
        Ok(())
    }
    /// # C: O(log planned homes)
    pub(crate) fn add_superblock(&mut self) -> Result<(), MountError> {
        self.add_range(crate::superblock::SUPERBLOCK_OFFSET, crate::superblock::SUPERBLOCK_LEN)
    }
    /// Each unknown allocation group modifies its bitmap and descriptor block;
    /// all of them share the already identified filesystem superblock range.
    /// # C: O(log planned homes)
    pub(crate) fn add_unknown_allocation_groups(&mut self, groups: usize) -> Result<(), MountError> {
        self.add_unknown_metadata(groups.checked_mul(2).ok_or(MountError::NoSpace)?)?;
        if groups != 0 { self.add_superblock()?; }
        Ok(())
    }
    /// # C: O(1)
    pub(crate) fn add_unknown_metadata(&mut self, blocks: usize) -> Result<(), MountError> {
        self.unknown = self.unknown.checked_add(blocks).ok_or(MountError::NoSpace)?;
        Ok(())
    }
    /// # C: O(1)
    pub(crate) fn add_revokes(&mut self, records: usize) -> Result<(), MountError> {
        self.revokes = self.revokes.checked_add(records).ok_or(MountError::NoSpace)?;
        Ok(())
    }
    /// # C: O(planned homes) to release the temporary set
    pub(crate) fn finish(self) -> Result<JournalCredits, MountError> {
        Ok(JournalCredits::new(self.metadata.len().checked_add(self.unknown).ok_or(MountError::NoSpace)?, self.revokes))
    }
}

impl Mount {
    /// A run grant publishes one group bitmap, one descriptor block and the
    /// common superblock, including any same-group unpublished-prefix cleanup.
    /// # C: O(1)
    pub(crate) fn allocation_credits(&self, groups: usize) -> Result<JournalCredits, MountError> {
        let mut plan = CreditPlan::new(self);
        plan.add_unknown_allocation_groups(groups.min(self.sb.group_count() as usize))?;
        plan.finish()
    }

    /// # C: O(blocks log groups + extra range homes)
    pub(crate) fn plan_free_blocks(&self, plan: &mut CreditPlan<'_>, blocks: &[u64],
        extra: &[(u64, usize)]) -> Result<(), MountError> {
        let groups = blocks.iter().map(|&block| self.group_of_block(block)).collect::<BTreeSet<_>>();
        plan.add_block_groups(groups)?;
        for &(offset, len) in extra { plan.add_range(offset, len)?; }
        if self.has_data_journal() && !self.behaviour().data.journals_data() {
            plan.add_revokes(blocks.len())?;
        }
        Ok(())
    }

    /// Worst-case split path for each independently located logical insertion.
    /// Existing extent nodes lie on one depth-limited path; every split adds
    /// one sibling and root promotion adds two children. Cleanup revisits the
    /// same allocation metadata and may retire every newly claimed block.
    /// # C: O(inode lookup + log planned homes)
    pub(crate) fn plan_mapping_growth(&self, plan: &mut CreditPlan<'_>, ino: u32,
        blocks: usize) -> Result<(), MountError> {
        self.plan_mapping_growth_for(plan, Some(ino), blocks)
    }

    /// An unattached completion may outlive quota file selection. Without an
    /// inode identity use the maximum extent shape and a distinct inode slot.
    /// # C: O(inode lookup + log planned homes)
    pub(crate) fn plan_mapping_growth_for(&self, plan: &mut CreditPlan<'_>, ino: Option<u32>,
        blocks: usize) -> Result<(), MountError> {
        if blocks == 0 { return Ok(()); }
        let inode = ino.map(|ino| self.read_inode(ino)).transpose()?;
        let (existing, fresh) = if inode.is_none_or(|i| i.i_flags & crate::inode::EXT4_EXTENTS_FL != 0) {
            let depth = usize::from(crate::inode::EXT4_MAX_EXTENT_DEPTH);
            (depth, depth.checked_add(2).ok_or(MountError::NoSpace)?)
        } else { (3, 3) }; // direct/single/double/triple indirect pointers
        let nodes = existing.checked_add(fresh).and_then(|n| n.checked_mul(blocks)).ok_or(MountError::NoSpace)?;
        let claims = fresh.checked_add(1).and_then(|n| n.checked_mul(blocks)).ok_or(MountError::NoSpace)?;
        if let Some(ino) = ino { plan.add_inode(ino)?; } else { plan.add_unknown_metadata(1)?; }
        plan.add_unknown_metadata(nodes)?;
        plan.add_unknown_allocation_groups(claims.min(self.sb.group_count() as usize))?;
        plan.add_revokes(claims)?;
        if inode.is_none_or(|i| self.inode_data_mode(i.mode, i.i_flags).journals_data()) {
            plan.add_unknown_metadata(blocks)?;
        }
        Ok(())
    }

    /// Sequential population of an initially empty extent inode. Physical
    /// fragmentation can create at most one extent record per data block.
    /// Half-full external nodes bound append splits, rather than charging a
    /// maximum-depth path independently for every block of one new inode.
    /// # C: O(maximum extent depth + log planned homes)
    pub(crate) fn plan_new_mapping_growth(&self, plan: &mut CreditPlan<'_>, blocks: usize)
        -> Result<(), MountError> {
        if blocks == 0 { return Ok(()); }
        let capacity = usize::from(crate::csum::extent_block_max(&self.sb, self.sb.block_size as usize));
        let half = (capacity / 2).max(1);
        let mut records = blocks;
        let mut nodes = 0usize;
        let mut height = 0usize;
        while records > 4 {
            height += 1;
            if height > usize::from(crate::inode::EXT4_MAX_EXTENT_DEPTH) { return Err(MountError::NoSpace); }
            records = 2usize.checked_add((records - 5) / half).ok_or(MountError::NoSpace)?;
            nodes = nodes.checked_add(records).ok_or(MountError::NoSpace)?;
        }
        // A failed final split may own siblings not yet linked into the tree.
        let fresh = nodes.checked_add(height.checked_mul(2).ok_or(MountError::NoSpace)?).ok_or(MountError::NoSpace)?;
        let claims = blocks.checked_add(fresh).ok_or(MountError::NoSpace)?;
        plan.add_unknown_metadata(fresh.checked_add(1).ok_or(MountError::NoSpace)?)?; // nodes + new inode slot
        plan.add_unknown_allocation_groups(claims.min(self.sb.group_count() as usize))?;
        plan.add_revokes(claims)?;
        Ok(())
    }
}

impl Mount {
    /// Joined helpers spend the outer operation's grant, and a mount without
    /// a live journal has no redo/revoke capacity to reserve. Never traverse
    /// a mapping or quota tree just to discard its estimate.
    /// # C: O(log active contexts) + planning
    pub(crate) fn planned_credits(&self, plan: impl FnOnce(&Self) -> Result<JournalCredits, MountError>)
        -> Result<JournalCredits, MountError> {
        if !self.has_data_journal() || self.current_handle() { return Ok(JournalCredits::ZERO); }
        plan(self)
    }

    /// # C: O(admission + planning + operation + journal I/O)
    pub(crate) fn run_journaled_planned<R>(&self,
        plan: impl FnOnce(&Self) -> Result<JournalCredits, MountError>,
        operation: impl FnOnce(&Self) -> Result<R, MountError>) -> Result<R, MountError> {
        self.run_journaled(self.planned_credits(plan)?, operation)
    }
}
