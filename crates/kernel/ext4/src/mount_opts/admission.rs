//! Resolve requested options once journal capabilities are known.
use super::{DataMode, DaxMode, Ext4MountOpts};
#[cfg(test)]
use super::Ext4Behaviour;

impl Ext4MountOpts {
    /// Resolve first-mount options before recovery or journal feature writes.
    /// `revoke_available` describes format capability, not an enabled bit.
    /// # C: O(1)
    pub(crate) fn resolve_data_mode(&mut self, journal: bool, revoke_available: bool,
        disk_default: bool) -> vfs::KResult<()> {
        // Linux records the capability-selected mode in s_def_mount_opt before
        // applying the caller's explicit override. Keep that immutable render
        // baseline distinct from the effective live answer.
        if !disk_default || !journal {
            self.behaviour_baseline.data = if !journal {
                DataMode::Writeback
            } else if revoke_available {
                DataMode::Ordered
            } else {
                DataMode::Journal
            };
        }
        if !journal {
            if self.data_specified || self.journal_checksum_specified
                || self.behaviour.journal_async_commit
                || self.behaviour.commit_secs != super::behaviour::DEFAULT_COMMIT_SECS
                || self.behaviour.data_error == super::DataErrorPolicy::Abort {
                return Err(vfs::VfsError::Einval);
            }
            self.behaviour.data = DataMode::Writeback;
        } else if !self.data_specified && !disk_default {
            self.behaviour.data = if revoke_available { DataMode::Ordered } else { DataMode::Journal };
        } else if self.behaviour.data != DataMode::Journal && !revoke_available {
            return Err(vfs::VfsError::Einval);
        }
        self.admit_data_mode(false)
    }

    /// Validate a candidate against the mounted effective mode. A remount
    /// cannot change journaling policy underneath existing mappings.
    /// # C: O(1)
    pub(crate) fn admit_remount(&mut self, current: &super::Ext4SbOpts,
        journal: bool) -> vfs::KResult<()> {
        if self.journal_target.is_some() { return Err(vfs::VfsError::Einval); }
        if self.data_specified && journal && self.behaviour.data != current.behaviour.data {
            return Err(vfs::VfsError::Einval);
        }
        if !journal {
            self.behaviour.data = current.behaviour.data;
            if self.data_error_specified {
                self.behaviour.data_error = current.behaviour.data_error;
            }
        }
        // Linux cannot switch these policies underneath existing mappings and
        // writeback state. Restating the live answer is harmless; changing it
        // during reconfigure is not.
        if current.behaviour.delalloc && !self.behaviour.delalloc {
            return Err(vfs::VfsError::Einval);
        }
        if self.behaviour.mbcache != current.behaviour.mbcache
            || self.behaviour.dax != current.behaviour.dax {
            return Err(vfs::VfsError::Einval);
        }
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
        legacy.resolve_data_mode(true, false, false).unwrap();
        assert_eq!(legacy.behaviour.data, DataMode::Journal);
        assert!(!legacy.behaviour.delalloc);
        let mut modern = request("");
        modern.resolve_data_mode(true, true, false).unwrap();
        assert_eq!(modern.behaviour.data, DataMode::Ordered);
        for mode in ["data=ordered", "data=writeback"] {
            assert!(request(mode).resolve_data_mode(true, false, false).is_err());
            request(mode).resolve_data_mode(true, true, false).unwrap();
        }
        let ordered = Ext4Behaviour { data: DataMode::Ordered, ..Default::default() };
        let mut disk_default = crate::mount_opts::parse_data("", ordered).unwrap();
        assert!(disk_default.resolve_data_mode(true, false, true).is_err(),
            "an on-disk ordered default still requires journal revoke support");
        let writeback = Ext4Behaviour { data: DataMode::Writeback, ..Default::default() };
        let mut disk_default = crate::mount_opts::parse_data("", writeback).unwrap();
        disk_default.resolve_data_mode(true, true, true).unwrap();
        assert_eq!(disk_default.behaviour.data, DataMode::Writeback);
        assert_eq!(disk_default.behaviour_baseline.data, DataMode::Writeback);
    }
    #[test]
    fn effective_mode_controls_capability_dependent_options() {
        request("journal_async_commit").resolve_data_mode(true, false, false).unwrap();
        assert!(request("journal_async_commit").resolve_data_mode(true, true, false).is_err());
        for option in ["dax=always", "delalloc"] {
            assert!(request(option).resolve_data_mode(true, false, false).is_err());
        }
        let mut ctx = request("dioread_nolock");
        ctx.resolve_data_mode(true, false, false).unwrap();
        assert!(!ctx.behaviour.dio_read_nolock);
    }
    #[test]
    fn nojournal_rejects_journal_only_first_mount_options() {
        for options in ["data=writeback", "commit=9", "journal_checksum",
                        "nojournal_checksum", "journal_async_commit", "data_err=abort"] {
            assert_eq!(request(options).resolve_data_mode(false, false, false).err(),
                Some(vfs::VfsError::Einval), "{options}");
        }
        request("barrier").resolve_data_mode(false, false, false).unwrap();
    }
    #[test]
    fn nojournal_remount_ignores_data_and_data_error_requests() {
        let current = crate::mount_opts::Ext4SbOpts {
            behaviour: Ext4Behaviour { data: DataMode::Writeback, ..Default::default() },
            ..Default::default()
        };
        let mut ctx = crate::mount_opts::parse_data(
            "data=ordered,data_err=abort,commit=9", current.behaviour).unwrap();
        ctx.admit_remount(&current, false).unwrap();
        assert_eq!(ctx.behaviour.data, DataMode::Writeback);
        assert_eq!(ctx.behaviour.data_error, super::super::DataErrorPolicy::Ignore);
        assert_eq!(ctx.behaviour.commit_secs, 9, "non-journal timing state follows Linux remount");
    }
    #[test]
    fn remount_preserves_effective_mode_and_refuses_mode_changes() {
        let current = crate::mount_opts::Ext4SbOpts { behaviour: Ext4Behaviour {
            data: DataMode::Journal, delalloc: false, dio_read_nolock: false,
            ..Default::default()
        }, ..Default::default() };
        let mut ctx = crate::mount_opts::parse_data("", current.behaviour).unwrap();
        ctx.admit_remount(&current, true).unwrap();
        assert_eq!(ctx.behaviour.data, DataMode::Journal);
        assert!(request("data=ordered").admit_remount(&current, true).is_err());
        assert!(request("dioread_nolock").admit_remount(&current, true).is_err());
        assert!(request("journal_dev=1").admit_remount(&Default::default(), true).is_err());
        assert!(request("journal_path=/dev/journal0").admit_remount(&Default::default(), true).is_err());
    }
    #[test]
    fn remount_preserves_mapping_and_writeback_policy() {
        let current = crate::mount_opts::Ext4SbOpts::default();
        for options in ["nodelalloc", "nombcache", "dax=never", "dax=inode"] {
            assert_eq!(request(options).admit_remount(&current, true).err(),
                Some(vfs::VfsError::Einval));
        }
        request("delalloc").admit_remount(&current, true).unwrap();
        let disabled = crate::mount_opts::Ext4SbOpts {
            behaviour: Ext4Behaviour { delalloc: false, ..Default::default() },
            ..Default::default()
        };
        request("delalloc").admit_remount(&disabled, true).unwrap();
    }
}
