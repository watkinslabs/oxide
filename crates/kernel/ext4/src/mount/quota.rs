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

    /// Charge/release quota for an exact on-disk i_blocks delta. # C: O(MAXQUOTAS log N)+FS
    pub(crate) fn account_i_blocks_delta(&self, ino: u32, old_sectors: u32, new_sectors: u32) -> Result<(), MountError> {
        if old_sectors == new_sectors { return Ok(()); }
        let Some(sb) = self.active_data_quota(ino) else { return Ok(()) };
        let raw = self.read_inode(ino)?;
        if !owns_data_quota(&raw) { return Ok(()); }
        if let Some(st) = sb.fs_info_as::<crate::rootfs::RootfsState>() {
            let store = st.frame_stores.lock().get(&(ino, raw.generation)).and_then(Weak::upgrade);
            if store.is_some_and(|store| store.delayed.record_sectors(old_sectors, new_sectors)) { return Ok(()); }
        }
        let usage = vfs::DquotUsage {
            space: old_sectors.abs_diff(new_sectors) as u64 * 512,
            reserved_space: 0,
            inodes: 0,
        };
        if new_sectors > old_sectors {
            vfs::dquot_charge_usage(&sb, raw.uid, raw.gid, raw.i_projid, usage).map_err(MountError::Quota)
        } else {
            vfs::dquot_release_usage(&sb, raw.uid, raw.gid, raw.i_projid, usage).map_err(MountError::Quota)
        }
    }

    pub(crate) fn rollback_i_blocks_delta(
        &self, ino: u32, charged_sectors: u32, old_sectors: u32, original: MountError,
    ) -> MountError {
        match self.account_i_blocks_delta(ino, charged_sectors, old_sectors) {
            Ok(()) => original,
            Err(e) => e,
        }
    }
}
