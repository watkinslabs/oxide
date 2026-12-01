//! Resolve requested options once journal capabilities are known.
use super::{DataMode, DaxMode, Ext4MountOpts};
#[cfg(test)]
use super::Ext4Behaviour;

impl Ext4MountOpts {
    /// Resolve first-mount options before recovery or journal feature writes.
    /// `revoke_available` describes format capability, not an enabled bit.
    /// # C: O(1)
    pub(crate) fn resolve_data_mode(&mut self, journal: bool, revoke_available: bool) -> vfs::KResult<()> {
        if !journal {
            self.behaviour.data = DataMode::Writeback;
        } else if !self.data_specified {
            self.behaviour.data = if revoke_available { DataMode::Ordered } else { DataMode::Journal };
        } else if self.behaviour.data != DataMode::Journal && !revoke_available {
            return Err(vfs::VfsError::Einval);
        }
        self.admit_data_mode(false)
    }

    /// Validate a candidate against the mounted effective mode. A remount
    /// cannot change journaling policy underneath existing mappings.
    /// # C: O(1)
    pub(crate) fn admit_remount(&mut self, current: &super::Ext4SbOpts) -> vfs::KResult<()> {
        if self.journal_target.is_some() { return Err(vfs::VfsError::Einval); }
        if self.data_specified && self.behaviour.data != current.behaviour.data { return Err(vfs::VfsError::Einval); }
        self.behaviour.data = current.behaviour.data;
        self.behaviour.journal_checksum = current.behaviour.journal_checksum;
        self.reconfigure = true;
        self.admit_data_mode(true)
    }

    fn admit_data_mode(&mut self, remount: bool) -> vfs::KResult<()> {
        self.validate_journal_mode()?;
        if self.behaviour.data == DataMode::Journal {
            if self.behaviour.dax == DaxMode::Always
                || (self.delalloc_specified && self.behaviour.delalloc)
                || (remount && self.behaviour.dio_read_nolock) {
                return Err(vfs::VfsError::Einval);
            }
            self.behaviour.delalloc = false;
            self.behaviour.dio_read_nolock = false;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(options: &str) -> alloc::boxed::Box<Ext4MountOpts> {
        crate::mount_opts::parse_data(options, Default::default()).unwrap()
    }
    #[test]
    fn journal_format_resolves_default_without_conflating_enabled_revoke() {
        let mut legacy = request("");
        legacy.resolve_data_mode(true, false).unwrap();
        assert_eq!(legacy.behaviour.data, DataMode::Journal);
        assert!(!legacy.behaviour.delalloc);
        let mut modern = request("");
        modern.resolve_data_mode(true, true).unwrap();
        assert_eq!(modern.behaviour.data, DataMode::Ordered);
        for mode in ["data=ordered", "data=writeback"] {
            assert!(request(mode).resolve_data_mode(true, false).is_err());
            request(mode).resolve_data_mode(true, true).unwrap();
        }
    }
    #[test]
    fn effective_mode_controls_capability_dependent_options() {
        request("journal_async_commit").resolve_data_mode(true, false).unwrap();
        assert!(request("journal_async_commit").resolve_data_mode(true, true).is_err());
        for option in ["dax=always", "delalloc"] {
            assert!(request(option).resolve_data_mode(true, false).is_err());
        }
        let mut ctx = request("dioread_nolock");
        ctx.resolve_data_mode(true, false).unwrap();
        assert!(!ctx.behaviour.dio_read_nolock);
    }
    #[test]
    fn remount_preserves_effective_mode_and_refuses_mode_changes() {
        let mut ctx = request("");
        ctx.admit_remount(&crate::mount_opts::Ext4SbOpts { behaviour: Ext4Behaviour { data: DataMode::Journal, ..Default::default() }, ..Default::default() }).unwrap();
        assert_eq!(ctx.behaviour.data, DataMode::Journal);
        let current = crate::mount_opts::Ext4SbOpts { behaviour: Ext4Behaviour { data: DataMode::Journal, ..Default::default() }, ..Default::default() };
        assert!(request("data=ordered").admit_remount(&current).is_err());
        assert!(request("dioread_nolock").admit_remount(&current).is_err());
        assert!(request("journal_dev=1").admit_remount(&Default::default()).is_err());
        assert!(request("journal_path=/dev/journal0").admit_remount(&Default::default()).is_err());
    }
}
