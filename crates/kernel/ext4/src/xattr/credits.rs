//! Operation-local bounds for xattr replacement and value inode reclamation.
use alloc::{string::String, vec::Vec};
use crate::{Mount, MountError};
use crate::mount::budgets::CreditPlan;

impl Mount {
    /// External content, its allocation metadata, and the possible retirement
    /// of the unreferenced provisional block.
    /// # C: O(log planned homes)
    pub(crate) fn plan_new_xattr_block(&self, plan: &mut CreditPlan<'_>) -> Result<(), MountError> {
        plan.add_unknown_metadata(1)?;
        plan.add_unknown_allocation_groups(1)?;
        plan.add_revokes(1)
    }

    /// # C: O(extent depth + quota placement)
    pub(crate) fn plan_new_ea_value(&self, plan: &mut CreditPlan<'_>, len: usize)
        -> Result<(), MountError> {
        let blocks = len.div_ceil(self.sb.block_size as usize);
        // EA slot, its inode bitmap/descriptor and orphan enrollment/splice.
        plan.add_unknown_metadata(5)?;
        plan.add_superblock()?;
        self.plan_new_mapping_growth(plan, blocks)?;
        // append_block publishes value contents through the metadata owner.
        plan.add_unknown_metadata(blocks)
    }

    /// Existing external values can lose their last reference. Their i_blocks
    /// accounts for both data and mapping nodes. Count each candidate only
    /// once, even when multiple attributes share it.
    /// # C: O(referenced EA inodes and mapping blocks)
    pub(crate) fn plan_xattr_retirement(&self, plan: &mut CreditPlan<'_>, ino: u32,
        raw: &[u8]) -> Result<(), MountError> {
        plan.add_inode(ino)?;
        let mut values = Vec::new();
        self.collect_ibody_ea_refs(raw, &mut values);
        let block = Self::file_acl_of(raw);
        if block != 0 {
            let image = self.read_metadata_block(block)?;
            super::collect_ea_inode_refs(&image, super::BLOCK_HDR_LEN, image.len(), &mut values);
            plan.add_range(block * u64::from(self.sb.block_size), self.sb.block_size as usize)?;
            self.plan_free_blocks(plan, &[block], &[])?;
        }
        values.sort_unstable();
        values.dedup();
        for value in values {
            let inode = self.read_inode(value)?;
            let blocks = usize::try_from(inode.i_blocks.div_ceil(u64::from(self.sb.sectors_per_block())))
                .map_err(|_| MountError::NoSpace)?;
            plan.add_inode(value)?;
            plan.add_unknown_metadata(blocks.checked_add(4).ok_or(MountError::NoSpace)?)?;
            plan.add_superblock()?;
            plan.add_unknown_allocation_groups(blocks.min(self.sb.group_count() as usize))?;
            plan.add_revokes(blocks)?;
        }
        if block != 0 || self.live_feature_incompat() & crate::superblock::INCOMPAT_EA_INODE != 0 {
            self.plan_inode_quota(plan, ino)?;
        }
        Ok(())
    }

    pub(super) fn xattr_credits(&self, ino: u32, entries: &[(String, Vec<u8>)])
        -> Result<crate::JournalCredits, MountError> {
        let (mut raw, _) = self.read_inode_bytes(ino)?;
        let mut plan = CreditPlan::new(self);
        self.plan_xattr_retirement(&mut plan, ino, &raw)?;
        if self.live_feature_compat() & crate::superblock::COMPAT_EXT_ATTR == 0 {
            plan.add_superblock()?;
        }
        let size = self.sb.inode_size as usize;
        let extra = Self::extra_isize_of(&raw, size);
        let start = super::EXT4_GOOD_OLD_INODE_SIZE + if extra == 0 { super::DEFAULT_EXTRA_ISIZE } else { extra };
        if super::encode_ibody(&mut raw, start, size, entries).is_err() {
            self.plan_new_xattr_block(&mut plan)?;
            if Self::file_acl_of(&raw) == 0 && self.live_feature_incompat() & crate::superblock::INCOMPAT_EA_INODE == 0 {
                self.plan_inode_quota(&mut plan, ino)?;
            }
            if self.live_feature_incompat() & crate::superblock::INCOMPAT_EA_INODE != 0 {
                for index in super::external::external_value_indices(entries, self.sb.block_size as usize)? {
                    self.plan_new_ea_value(&mut plan, entries[index].1.len())?;
                }
            }
        }
        plan.finish()
    }
}
