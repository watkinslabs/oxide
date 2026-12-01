//! Per-operation admission for persistent dquot records and their qtree.
use crate::{Mount, MountError};
use crate::mount::budgets::CreditPlan;
use super::backend::{qtree_depth, QBLK_SIZE};

impl Mount {
    /// Detached conversion owns capacity before classes or backing quota
    /// files can change. Reserve the same record contract for every class.
    /// # C: O(quota types × quota tree depth)
    pub(crate) fn plan_possible_quota(&self, plan: &mut CreditPlan<'_>) -> Result<(), MountError> {
        for _ in 0..vfs::MAXQUOTAS { self.plan_record_lifetime(plan, None)?; }
        Ok(())
    }

    /// One path can append depth-1 index blocks and a record block.
    /// Free-entry list insertion/removal touches the head and both neighbors.
    /// Rollback uses the same path; both a replacement record and its neighbors
    /// may differ after an unsuccessful release.
    pub(super) fn plan_record_lifetime(&self, plan: &mut CreditPlan<'_>, ino: Option<u32>)
        -> Result<(), MountError> {
        let depth = qtree_depth();
        let bytes = depth * QBLK_SIZE;
        let fs_blocks = (bytes + self.sb.block_size as usize - QBLK_SIZE).div_ceil(self.sb.block_size as usize);
        self.plan_mapping_growth_for(plan, ino, fs_blocks)?;
        plan.add_unknown_metadata(2 * (depth + 1 + 3) + 1)
    }


    /// Plan quota record acquisition, accounting, and possible release for the
    /// active quota files. Their own backing blocks and EA value inodes are
    /// exempt from recursive charges. # C: O(active quota classes)
    pub(crate) fn plan_inode_quota(&self, plan: &mut CreditPlan<'_>, ino: u32)
        -> Result<(), MountError> {
        let Some(sb) = self.active_data_quota(ino) else { return Ok(()); };
        let inode = self.read_inode(ino)?;
        if inode.i_flags & crate::inode::flags::EXT4_EA_INODE_FL != 0 { return Ok(()); }
        self.plan_new_inode_quota(plan, &sb)
    }

    /// # C: O(enabled quota types × quota tree depth)
    pub(crate) fn plan_new_inode_quota(&self, plan: &mut CreditPlan<'_>,
        sb: &vfs::SuperBlock) -> Result<(), MountError> {
        let Some(ops) = sb.s_dquot.any_operations() else { return Ok(()); };
        let Some(ext4) = super::backend::ops_as_ext4(ops.as_ref()) else { return Ok(()); };
        for slot in 0..vfs::MAXQUOTAS {
            let kind = vfs::QuotaType::from_slot(slot);
            if sb.s_dquot.is_enabled(kind) {
                let ino = ext4.file_ino(kind).map_err(MountError::Quota)?;
                self.plan_record_lifetime(plan, Some(ino))?;
            }
        }
        Ok(())
    }
}
