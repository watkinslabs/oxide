#[cfg(feature = "debug-mount")]
impl super::Mount {
    /// Emit mount geometry and the canonical reserved-block ranges when the
    /// filesystem's debug policy is active. # C: O(system zones)
    pub(crate) fn debug_mount_state(&self) {
        if !self.behaviour().debug { return; }
        klog::write_raw(b"[EXT4-DEBUG mount bs=");
        klog::write_dec_u64(u64::from(self.sb.block_size));
        klog::write_raw(b" groups=");
        klog::write_dec_u64(u64::from(self.sb.group_count()));
        klog::write_raw(b" bpg=");
        klog::write_dec_u64(u64::from(self.sb.blocks_per_group));
        klog::write_raw(b" ipg=");
        klog::write_dec_u64(u64::from(self.sb.inodes_per_group));
        klog::write_raw(b" zones=");
        klog::write_dec_u64(self.system_zones.len() as u64);
        klog::write_raw(b"]\n");
        for &(start, end) in &self.system_zones {
            klog::write_raw(b"[EXT4-DEBUG system-zone start=");
            klog::write_dec_u64(start);
            klog::write_raw(b" end=");
            klog::write_dec_u64(end);
            klog::write_raw(b"]\n");
        }
    }

    /// Emit the recovery action selected for one persistent orphan. # C: O(1)
    pub(crate) fn debug_orphan_recovery(&self, inode: &crate::inode::Inode) {
        if !self.behaviour().debug { return; }
        klog::write_raw(if inode.links_count == 0 {
            b"[EXT4-DEBUG orphan delete ino="
        } else {
            b"[EXT4-DEBUG orphan truncate ino="
        });
        klog::write_dec_u64(u64::from(inode.ino));
        if inode.links_count != 0 {
            klog::write_raw(b" size=");
            klog::write_dec_u64(inode.size);
        }
        klog::write_raw(b"]\n");
    }
}
