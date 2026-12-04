use alloc::sync::Weak;

use super::{Mount, MountError};

/// Hidden value storage is charged to referencing parents, never twice to
/// its own backing inode. Call after obtaining the operation's actual raw inode.
fn owns_data_quota(raw: &crate::Inode) -> bool {
    raw.i_flags & crate::inode::flags::EXT4_EA_INODE_FL == 0
}

impl Mount {
    /// Back-stamp the owning VFS superblock for quota accounting. # C: O(1)
    pub fn set_vfs_superblock(&self, sb: Weak<vfs::SuperBlock>) {
        *self.quota_sb.lock() = sb;
    }

    pub(crate) fn vfs_superblock(&self) -> Option<alloc::sync::Arc<vfs::SuperBlock>> {
        self.quota_sb.lock().upgrade()
    }

    pub(crate) fn active_data_quota(&self, ino: u32) -> Option<alloc::sync::Arc<vfs::SuperBlock>> {
        if self.sb.is_quota_inode(ino) { return None; }
        let sb = self.vfs_superblock()?;
        if ![vfs::QuotaType::User, vfs::QuotaType::Group, vfs::QuotaType::Project].iter()
            .any(|&kind| sb.s_dquot.is_enabled(kind)) || crate::quota::is_active_quota_file(&sb, ino) { return None; }
        Some(sb)
    }

    /// Release the inode-count charge at the final ext4 inode-free boundary.
    /// The caller owns the deletion transaction and has already prepared the
    /// inode bitmap publication, so every eviction and recovery path uses the
    /// same accounting owner. # C: O(MAXQUOTAS log N)+FS
    pub(crate) fn release_inode_quota(&self, ino: u32, raw: &crate::Inode) -> Result<(), MountError> {
        let Some(sb) = self.active_data_quota(ino) else { return Ok(()) };
        if !owns_data_quota(raw) { return Ok(()); }
        vfs::dquot_free_inode(&sb, raw.uid, raw.gid, raw.i_projid,
            vfs::DquotUsage::inode(0, 0)).map_err(MountError::Quota)
    }

    pub(crate) fn adjust_data_quota(&self, ino: u32, raw: Option<&crate::Inode>, used: i64, reserved: i64, enforce: bool)
        -> Result<(), MountError>
    {
        let Some(sb) = self.active_data_quota(ino) else { return Ok(()) };
        let owned;
        let raw = if let Some(raw) = raw { raw } else { owned = self.read_inode(ino)?; &owned };
        if !owns_data_quota(raw) { return Ok(()); }
        let ids = [vfs::Kqid::user(raw.uid), vfs::Kqid::group(raw.gid), vfs::Kqid::project(raw.i_projid)];
        vfs::quota::dquot_adjust_space(&sb, ids, used, reserved, enforce).map_err(MountError::Quota)
    }

    /// Charge the referencing inode once per EA-inode value reference. The
    /// hidden inode itself owns no dquot; its data-space charge is already
    /// projected through the parent's `i_blocks`. # C: O(MAXQUOTAS log N)+FS
    pub(crate) fn account_ea_inode_refs(&self, ino: u32, old: u64, new: u64)
        -> Result<(), MountError>
    {
        if old == new { return Ok(()); }
        let Some(sb) = self.active_data_quota(ino) else { return Ok(()); };
        let raw = self.read_inode(ino)?;
        if !owns_data_quota(&raw) { return Ok(()); }
        let usage = vfs::DquotUsage { space: 0, reserved_space: 0, inodes: old.abs_diff(new) };
        if new > old {
            vfs::dquot_charge_usage(&sb, raw.uid, raw.gid, raw.i_projid, usage).map_err(MountError::Quota)
        } else {
            vfs::dquot_release_usage(&sb, raw.uid, raw.gid, raw.i_projid, usage).map_err(MountError::Quota)
        }
    }

    /// Acquire actual reservation accounting owners before truncate publication.
    /// Caller retains quota activation exclusion through completion. # C: O(active quota classes + inode lookup)
    pub(crate) fn prepare_reserved_quota_release(&self, ino: u32, bytes: u64)
        -> Result<Option<vfs::quota::PreparedReservedRelease>, MountError>
    {
        let Some(sb) = self.active_data_quota(ino) else { return Ok(None) };
        let raw = self.read_inode(ino)?;
        if !owns_data_quota(&raw) { return Ok(None); }
        let ids = [vfs::Kqid::user(raw.uid), vfs::Kqid::group(raw.gid), vfs::Kqid::project(raw.i_projid)];
        vfs::quota::prepare_reserved_space_release(sb, ids, bytes).map(Some).map_err(MountError::Quota)
    }

    /// Account normalized sector counts without truncating high inode fields.
    /// # C: O(MAXQUOTAS log N)+FS
    pub(crate) fn account_i_blocks_delta64(&self, ino: u32, old_sectors: u64, new_sectors: u64) -> Result<(), MountError> {
        if old_sectors == new_sectors { return Ok(()); }
        let Some(sb) = self.active_data_quota(ino) else { return Ok(()) };
        let raw = self.read_inode(ino)?;
        if !owns_data_quota(&raw) { return Ok(()); }
        if let Some(st) = sb.fs_info_as::<crate::rootfs::RootfsState>() {
            let store = st.frame_stores.lock().get(&(ino, raw.generation)).and_then(Weak::upgrade);
            if let Some(store) = store {
                if store.delayed.record_sectors(old_sectors, new_sectors)? { return Ok(()); }
            }
        }
        let usage = vfs::DquotUsage {
            space: old_sectors.abs_diff(new_sectors).checked_mul(512).ok_or(MountError::BadBlock)?,
            reserved_space: 0,
            inodes: 0,
        };
        if new_sectors > old_sectors {
            vfs::dquot_charge_usage(&sb, raw.uid, raw.gid, raw.i_projid, usage).map_err(MountError::Quota)
        } else {
            vfs::dquot_release_usage(&sb, raw.uid, raw.gid, raw.i_projid, usage).map_err(MountError::Quota)
        }
    }

    /// Restore the same canonical quota owner after failed preparation.
    /// # C: O(MAXQUOTAS log N)+FS
    pub(crate) fn rollback_i_blocks_delta64(&self, ino: u32, charged_sectors: u64, old_sectors: u64, original: MountError)
        -> MountError
    {
        if self.journal_aborted.load(core::sync::atomic::Ordering::Acquire) { return original; }
        match self.account_i_blocks_delta64(ino, charged_sectors, old_sectors) {
            Ok(()) => original,
            Err(e) => e,
        }
    }
}
