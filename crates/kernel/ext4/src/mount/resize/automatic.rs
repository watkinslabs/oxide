use crate::{Mount, MountError};

impl Mount {
    /// Grow to `target_blocks`, extending the final group before adding groups.
    /// # C: O(groups added * group metadata)
    pub fn resize_fs(&self, target_blocks: u64) -> Result<(), MountError> {
        if self.dev.is_read_only() { return Err(MountError::ReadOnly); }
        if self.sb.has_bigalloc() { return Err(MountError::UnsupportedFeature); }
        let _resize = self.resize_operation()?;
        // SAFETY: resize ioctl execution is sleepable process context.
        let _control = unsafe { self.ioctl_control.lock() };
        let mut current = self.blocks_count();
        if target_blocks == 0 || target_blocks == current { return Ok(()); }
        if target_blocks < current { return Err(MountError::BadBlock); }

        let bpg = u64::from(self.sb.blocks_per_group);
        let first = u64::from(self.sb.first_data_block);
        if bpg == 0 { return Err(MountError::BadBlock); }
        let used = current.checked_sub(first).ok_or(MountError::BadBlock)?;
        let partial = used % bpg;
        if partial != 0 {
            let group_end = current.checked_add(bpg - partial).ok_or(MountError::BadBlock)?;
            self.group_extend_locked(target_blocks.min(group_end))?;
            current = self.blocks_count();
        }
        while current < target_blocks {
            let group = self.group_count();
            let gdt_len = self.state.lock().gdt_len;
            let gdt_blocks = gdt_len.div_ceil(self.sb.block_size as usize) as u32;
            let overhead = self.new_group_overhead(group, gdt_blocks)
                .ok_or(MountError::BadBlock)?;
            let blocks_count = u32::try_from((target_blocks - current).min(bpg))
                .map_err(|_| MountError::BadBlock)?;
            let block_bitmap = current.checked_add(u64::from(overhead)).ok_or(MountError::BadBlock)?;
            let inode_bitmap = block_bitmap.checked_add(1).ok_or(MountError::BadBlock)?;
            let inode_table = inode_bitmap.checked_add(1).ok_or(MountError::BadBlock)?;
            self.group_add_locked(vfs::Ext4NewGroupInput { group, block_bitmap, inode_bitmap,
                inode_table, blocks_count, reserved_blocks: 0 })?;
            current = self.blocks_count();
        }
        Ok(())
    }
}
