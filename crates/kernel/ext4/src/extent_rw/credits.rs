//! Journal homes touched by a bounded mapping edit, including its error cleanup.
use crate::{Mount, MountError, inode};
use crate::mount::{JournalCredits, budgets::CreditPlan};

impl Mount {
    /// Price a newly inserted mapping and its removal if the data write fails.
    /// Unpublished nodes use bitmap accounting even when they have no redo image.
    /// # C: O(1)
    fn plan_mapping_edits(&self, plan: &mut CreditPlan<'_>, depth: usize, fresh: usize,
        holes: usize, edits: usize) -> Result<(), MountError> {
        let count = |a: usize, b: usize| a.checked_mul(b).ok_or(MountError::BadBlock);
        let new_nodes = count(fresh, edits)?;
        let data_and_nodes = holes.checked_add(new_nodes).ok_or(MountError::BadBlock)?;
        let paths = count(depth, edits)?;
        // An undo punch can split the surviving run and contract singleton ancestors.
        let undo_nodes = count(fresh, holes)?;
        let retired = count(depth, holes)?;
        plan.add_unknown_metadata(paths)?;
        plan.add_unknown_metadata(new_nodes)?;
        plan.add_unknown_metadata(undo_nodes)?;
        plan.add_unknown_metadata(retired)?;
        let allocations = data_and_nodes.checked_add(undo_nodes).ok_or(MountError::BadBlock)?;
        plan.add_unknown_allocation_groups(allocations.checked_add(retired).ok_or(MountError::BadBlock)?.min(self.sb.group_count() as usize))?;
        plan.add_revokes(allocations.checked_add(retired).ok_or(MountError::BadBlock)?)
    }

    /// Price the current mapping, excluding quota files charged by the caller.
    /// The snapshot must be revalidated after obtaining mapping exclusion.
    /// # C: O(touched blocks × tree depth + checkpoint aliases)
    pub(crate) fn plan_mapping_write(&self, plan: &mut CreditPlan<'_>, ino: u32, off: u64, len: usize)
        -> Result<(), MountError> {
        if len == 0 { return Ok(()); }
        let raw = self.read_inode(ino)?;
        let bs = u64::from(self.sb.block_size);
        let end = off.checked_add(len as u64).ok_or(MountError::BadBlock)?;
        let start = off / bs;
        let after = end.div_ceil(bs);
        if after > 1u64 << 32 { return Err(MountError::BadBlock); }
        plan.add_inode(ino)?;
        let inline = raw.i_flags & inode::EXT4_INLINE_DATA_FL != 0;
        if inline && crate::mount::inline::fits(self, ino, end.max(raw.size))? { return Ok(()); }
        let extents = raw.i_flags & inode::EXT4_EXTENTS_FL != 0;
        let mut holes = usize::from(inline && raw.size != 0 && start != 0);
        let mut conversions = 0usize;
        let mut visited_run = None;
        let journal_data = self.inode_data_mode(raw.mode, raw.i_flags).journals_data();
        for block in start..after {
            if inline { holes += 1; continue; }
            let logical = block as u32;
            if extents {
                let hdr = inode::parse_extent_header(&raw.i_block)?;
                let entry = if let Some(entry) = visited_run.filter(|e: &inode::Extent|
                    block < u64::from(e.block) + u64::from(e.real_len())) { Some(entry) }
                    else {
                        self.leaf_extents_for_insert(&raw.i_block, &hdr, logical)?.into_iter().find(|e|
                            u64::from(e.block) <= block && block < u64::from(e.block) + u64::from(e.real_len()))
                    };
                if let Some(entry) = entry {
                    if entry.is_unwritten() {
                        conversions += 1;
                        if visited_run.is_none_or(|e| e.block != entry.block) {
                            // A failed split may initialize the unexposed remainder of this run.
                            // Only redo/checkpoint aliases consume journal data homes.
                            let first = entry.start_lba();
                            let after = first + u64::from(entry.real_len());
                            let aliases = {
                                let state = self.state.lock();
                                state.metadata_buffers.range(first..after).filter(|(lba, _)| state.metadata_pinned(**lba)).count()
                            };
                            plan.add_unknown_metadata(aliases)?;
                        }
                    }
                    if journal_data { plan.add_range((entry.start_lba() + block - u64::from(entry.block)) * bs, bs as usize)?; }
                } else { holes += 1; }
                visited_run = entry;
            } else {
                match self.resolve_pblock(&raw, logical) {
                    Ok(physical) => if journal_data { plan.add_range(physical * bs, bs as usize)?; },
                    Err(MountError::NotFound) => holes += 1,
                    Err(error) => return Err(error),
                }
            }
        }
        if journal_data { plan.add_unknown_metadata(holes)?; }
        let edits = holes.checked_add(conversions).ok_or(MountError::BadBlock)?;
        if edits == 0 { return Ok(()); }
        if !extents && !inline {
            // A disconnected indirect branch has at most three pointer tables.
            plan.add_unknown_metadata(3 * holes)?;
            plan.add_unknown_allocation_groups(4 * holes)?;
            return plan.add_revokes(4 * holes);
        }
        let (depth, fresh) = if inline && edits <= 4 { (0, 0) }
        else if inline { return self.plan_mapping_growth(plan, ino, edits); }
        else {
            let h = inode::parse_extent_header(&raw.i_block)?;
            let d = usize::from(h.depth);
            if d == 0 && usize::from(h.entries) + 2 * edits <= usize::from(h.max) { (0, 0) }
            else if edits == 1 { (d, d + 2) }
            else { return self.plan_mapping_growth(plan, ino, edits); }
        };
        self.plan_mapping_edits(plan, depth, fresh, holes, edits)
    }

    /// # C: O(touched mappings and active quota records)
    pub(crate) fn write_credits(&self, ino: u32, off: u64, len: usize) -> Result<JournalCredits, MountError> {
        if !self.has_data_journal() || len == 0 { return Ok(JournalCredits::ZERO); }
        let mut plan = CreditPlan::new(self);
        self.plan_mapping_write(&mut plan, ino, off, len)?;
        self.plan_inode_quota(&mut plan, ino)?;
        plan.finish()
    }

    /// Choose a prefix that fits an empty journal. Stop at a filesystem-block
    /// boundary so a restarted operation never claims the same granule twice.
    /// # C: O(mapping estimates for successively halved prefixes)
    pub(crate) fn write_credit_window(&self, ino: u32, off: u64, limit: usize)
        -> Result<(usize, JournalCredits), MountError> {
        let bs = u64::from(self.sb.block_size);
        let mut len = limit;
        loop {
            let credits = self.write_credits(ino, off, len)?;
            if self.journal_request_fits(credits)? { return Ok((len, credits)); }
            let blocks = crate::mount::budgets::fs_blocks_for_bytes(self.sb.block_size, off, len)?;
            if blocks <= 1 { return Err(MountError::NoSpace); }
            len = (blocks / 2) * bs as usize - (off % bs) as usize;
        }
    }
}
