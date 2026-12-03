//! Namespace/inode operation proofs, composed before journal admission.
use crate::{JournalCredits, Mount, MountError};
use crate::mount::budgets::CreditPlan;

impl Mount {
    /// Allocation changes one inode bitmap, its descriptor, and the superblock.
    /// The selected group is not known until the allocator owns its group lock.
    /// # C: O(1)
    pub(crate) fn inode_allocation_credits(&self) -> Result<JournalCredits, MountError> {
        let mut plan = CreditPlan::new(self);
        plan.add_unknown_metadata(2)?;
        plan.add_superblock()?;
        plan.finish()
    }

    /// Free uses the same bitmap/descriptor counters plus caller publication ranges.
    /// # C: O(caller ranges)
    pub(crate) fn inode_free_credits(&self, extra: &[(u64, usize)]) -> Result<JournalCredits, MountError> {
        let mut plan = CreditPlan::new(self);
        for &(offset, length) in extra { plan.add_range(offset, length)?; }
        plan.add_unknown_metadata(2)?;
        plan.add_superblock()?;
        plan.finish()
    }

    /// At most one leaf split, an interior split and a root promotion can
    /// precede insertion. Converting an inline directory may append block
    /// zero before the linear-to-indexed conversion.
    /// # C: O(directory and extent path depth)
    pub(crate) fn plan_dir_insert(&self, plan: &mut CreditPlan<'_>, parent: u32)
        -> Result<(), MountError> {
        let node = self.read_inode(parent)?;
        self.plan_dir_insert_with_inode(plan, &node)
    }

    /// Plan insertion from the locked parent image already owned by a namespace operation.
    /// # C: O(directory and extent path depth)
    pub(crate) fn plan_dir_insert_with_inode(&self, plan: &mut CreditPlan<'_>, node: &crate::inode::Inode)
        -> Result<(), MountError> {
        let parent = node.ino;
        let inline = node.i_flags & crate::inode::EXT4_INLINE_DATA_FL != 0;
        let indexed = node.i_flags & crate::htree::EXT4_INDEX_FL != 0;
        let index_enabled = self.live_feature_compat() & crate::superblock::COMPAT_DIR_INDEX != 0;
        let blocks = if indexed { self.max_dx_levels() + 1 }
            else if inline && index_enabled { 3 }
            else if index_enabled && node.size <= u64::from(self.sb.block_size) || inline { 2 }
            else { 1 };
        plan.add_inode(parent)?;
        // Existing root, each interior ancestor and leaf, plus new siblings.
        plan.add_unknown_metadata(if indexed { self.max_dx_levels() + 2 + blocks } else { 1 + blocks })?;
        let inline_extents_fit = node.i_flags & crate::inode::EXT4_EXTENTS_FL != 0 && {
            let h = crate::inode::parse_extent_header(&node.i_block)?;
            h.depth == 0 && usize::from(h.entries) + blocks <= usize::from(h.max)
        };
        if inline || inline_extents_fit {
            plan.add_unknown_allocation_groups(blocks.min(self.sb.group_count() as usize))?;
            plan.add_revokes(blocks)?;
        } else {
            self.plan_mapping_growth(plan, parent, blocks)?;
        }
        self.plan_inode_quota(plan, parent)
    }

    /// # C: O(initial mapping and quota placement)
    pub(crate) fn plan_new_namespace_inode(&self, plan: &mut CreditPlan<'_>, child_blocks: usize,
        metadata: &crate::ialloc::CreateMetadata) -> Result<(), MountError> {
        // Inode slot, inode bitmap, descriptor and (on failure) orphan
        // publication/removal. The same groups service rollback.
        plan.add_unknown_metadata(3 + usize::from(self.has_data_journal()) * 2)?;
        plan.add_superblock()?;
        self.plan_new_mapping_growth(plan, child_blocks)?;
        plan.add_unknown_metadata(child_blocks)?;
        metadata.plan_storage(self, plan)?;
        if let Some(sb) = self.vfs_superblock() { self.plan_new_inode_quota(plan, &sb)?; }
        Ok(())
    }

    /// # C: O(directory path + quota and xattr placement)
    pub(crate) fn create_credits(&self, parent: Option<u32>, child_blocks: usize,
        metadata: &crate::ialloc::CreateMetadata) -> Result<JournalCredits, MountError> {
        let mut plan = CreditPlan::new(self);
        if let Some(parent) = parent { self.plan_dir_insert(&mut plan, parent)?; }
        self.plan_new_namespace_inode(&mut plan, child_blocks, metadata)?;
        plan.finish()
    }

    /// Plan creation from the live parent inode carried by the namespace owner.
    /// # C: O(directory path + quota and xattr placement)
    pub(crate) fn create_credits_with_parent(&self, parent: &crate::inode::Inode, child_blocks: usize,
        metadata: &crate::ialloc::CreateMetadata) -> Result<JournalCredits, MountError> {
        let mut plan = CreditPlan::new(self);
        self.plan_dir_insert_with_inode(&mut plan, parent)?;
        self.plan_new_namespace_inode(&mut plan, child_blocks, metadata)?;
        plan.finish()
    }

    /// Removal modifies parent/target inode slots, one name leaf and one
    /// recovery location (orphan-file block or chain head). No physical free.
    /// Inline names and shared inode-table blocks only reduce this upper bound.
    /// # C: O(1)
    pub(crate) fn namespace_removal_credits(&self, parent: u32) -> Result<JournalCredits, MountError> {
        let mut plan = CreditPlan::new(self);
        plan.add_inode(parent)?;
        plan.add_unknown_metadata(3)?;
        plan.finish()
    }

    /// Recovery edits touch each candidate inode plus at most one file slot
    /// block; chain enrollment additionally modifies the common head range.
    /// Removal can substitute a predecessor inode for that unknown slot block.
    /// # C: O(candidates + caller ranges)
    pub(crate) fn orphan_metadata_credits(&self, inos: &[u32], extra: &[(u64, usize)])
        -> Result<JournalCredits, MountError>
    {
        let mut plan = CreditPlan::new(self);
        for &(offset, length) in extra { plan.add_range(offset, length)?; }
        for &ino in inos { plan.add_inode(ino)?; }
        if !inos.is_empty() && self.has_data_journal() {
            plan.add_unknown_metadata(inos.len())?;
            plan.add_superblock()?;
        }
        plan.finish()
    }
}
