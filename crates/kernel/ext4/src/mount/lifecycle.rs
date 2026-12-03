use crate::mount::{Mount, MountError};
use crate::superblock::{
    COMPAT_DIR_INDEX, COMPAT_ORPHAN_FILE, RO_COMPAT_ORPHAN_PRESENT, SB_OFF_FEATURE_RO_COMPAT, SB_OFF_FLAGS, SIGNED_HASH, UNSIGNED_HASH, EXT4_ERROR_FS, EXT4_VALID_FS, INCOMPAT_RECOVER, SB_OFF_FEATURE_INCOMPAT, SB_OFF_MNT_COUNT,
    SB_OFF_MTIME, SB_OFF_STATE, SB_OFF_WTIME, SUPERBLOCK_LEN,
};

#[derive(Clone, Copy, Eq, PartialEq)]
enum Transition { Mount, Freeze, Thaw, ReadOnly, Unmount, RecoveryComplete }

pub(crate) trait OrphanRecoveryScope {
    fn begin(&mut self);
    fn finish(&mut self) -> Result<(), MountError>;
}

impl Mount {
    #[inline(never)]
    fn orphan_recovery_blocked_by_error(&self, read_only: bool) -> Result<bool, MountError> {
        if self.sb.mount_state & EXT4_ERROR_FS == 0 {
            return Ok(false);
        }
        if !read_only && self.read_sb_last_orphan()? != 0 {
            self.clear_legacy_orphan_head()?;
        }
        Ok(true)
    }

    #[inline(always)]
    fn orphan_recovery_eligible(&self, read_only: bool) -> Result<bool, MountError> {
        if self.dev.is_read_only() || (read_only && self.behaviour().noload) { return Ok(false); }
        if read_only && self.sb.feature_ro_compat & !crate::superblock::SUPPORTED_RO_COMPAT != 0 {
            return Ok(false);
        }
        Ok(!self.orphan_recovery_blocked_by_error(read_only)?)
    }

    #[inline(always)]
    fn finish_orphan_recovery_marker(&self, read_only: bool) -> Result<(), MountError> {
        if read_only && self.has_data_journal() &&
            (self.sb.feature_incompat & INCOMPAT_RECOVER != 0 || self.sb.feature_ro_compat & RO_COMPAT_ORPHAN_PRESENT != 0) {
            self.write_state(Transition::RecoveryComplete)?;
        }
        Ok(())
    }

    /// Current mount writeback phase. # C: O(1)
    pub(crate) fn writeback_state(&self) -> crate::mount::WritebackState {
        // SAFETY: mount lifecycle callers run in sleepable task context.
        *unsafe { self.background_active.lock() }
    }

    /// Block journal admission through the final home-block write. Recovery
    /// bits describe the journal itself and must survive independently of it.
    fn write_state(&self, transition: Transition) -> Result<(), MountError> {
        self.flush_error_history()?;
        let _publisher = self.begin_journal_commit().ok_or(MountError::BlockIo)?;
        let _updates = self.lock_journal_updates();
        self.check_journal_writable()?;
        self.commit_batch_inner()?;
        self.checkpoint_pending()?;
        let bs = u64::from(self.sb.block_size);
        let superblock_offset = self.superblock_offset();
        let lba = superblock_offset / bs;
        let off = (superblock_offset % bs) as usize;
        let mut block = self.read_metadata_block(lba)?;
        let sb = &mut block[off..off + SUPERBLOCK_LEN];
        let current = u16::from_le_bytes(sb[SB_OFF_STATE..SB_OFF_STATE + 2].try_into().unwrap());
        let journaled = self.has_data_journal();
        let state = match transition {
            Transition::Mount if !journaled => current & !EXT4_VALID_FS,
            Transition::ReadOnly | Transition::Unmount => self.sb.mount_state | (current & EXT4_ERROR_FS),
            _ => current,
        };
        sb[SB_OFF_STATE..SB_OFF_STATE + 2].copy_from_slice(&state.to_le_bytes());
        let writable = matches!(transition, Transition::Mount | Transition::Thaw);
        if journaled {
            set_feature(sb, SB_OFF_FEATURE_INCOMPAT, INCOMPAT_RECOVER, writable);
            if self.sb.feature_compat & COMPAT_ORPHAN_FILE != 0 {
                let present = writable || !self.orphan_file_entries()?.is_empty();
                if matches!(transition, Transition::ReadOnly | Transition::RecoveryComplete) && present {
                    return Err(MountError::BadBlock);
                }
                set_feature(sb, SB_OFF_FEATURE_RO_COMPAT, RO_COMPAT_ORPHAN_PRESENT, present);
            }
        }
        let now = (self.current_time().sec as u32).to_le_bytes();
        if transition == Transition::Mount {
            if self.live_feature_compat() & COMPAT_DIR_INDEX != 0 {
                let flags = &mut sb[SB_OFF_FLAGS..SB_OFF_FLAGS + 4];
                let bits = u32::from_le_bytes((&*flags).try_into().unwrap());
                if bits & (SIGNED_HASH | UNSIGNED_HASH) == 0 {
                    flags.copy_from_slice(&(bits | UNSIGNED_HASH).to_le_bytes());
                }
            }
            let count = &mut sb[SB_OFF_MNT_COUNT..SB_OFF_MNT_COUNT + 2];
            let n = u16::from_le_bytes((&*count).try_into().unwrap());
            count.copy_from_slice(&n.saturating_add(1).to_le_bytes());
            sb[SB_OFF_MTIME..SB_OFF_MTIME + 4].copy_from_slice(&now);
        }
        if transition != Transition::RecoveryComplete {
            sb[SB_OFF_WTIME..SB_OFF_WTIME + 4].copy_from_slice(&now);
        }
        crate::csum::stamp_superblock_csum(&self.sb, sb);
        let result = if self.behaviour().barrier {
            super::write_durable_block(&*self.dev, lba * bs, &block, sched::ioprio::DEFAULT)
        } else {
            super::io_write_byte_range(&*self.dev, lba * bs, &block)
        };
        self.invalidate_metadata_cache_range(lba * bs, block.len());
        result
    }

    /// The VFS synced file data before closing filesystem-writer admission.
    /// This phase seals and persists metadata only.
    pub(crate) fn freeze_disk(&self) -> Result<(), MountError> { self.write_state(Transition::Freeze) }

    pub(crate) fn thaw_disk(&self) -> Result<(), MountError> { self.write_state(Transition::Thaw) }

    /// Qualify a read-only remount without retiring live orphan recovery.
    /// Freeze snapshots and final unmount have separate lifetime contracts. # C: O(checkpoint + SB I/O)
    pub(crate) fn mark_state_readonly(&self) -> Result<(), MountError> {
        self.write_state(Transition::ReadOnly)?;
        self.message_remount_readonly();
        Ok(())
    }

    /// Orphans may need disk writes even when the resulting mount is RO.
    /// Unknown RO-compatible layouts suppress orphan manipulation. # C: O(orphans)
    pub(crate) fn finish_orphan_recovery(&self, read_only: bool) -> Result<(), MountError> {
        if !self.orphan_recovery_eligible(read_only)? { return Ok(()); }
        self.orphan_cleanup(None)?;
        self.finish_orphan_recovery_marker(read_only)
    }

    /// Run eligible orphan recovery inside one caller-owned accounting scope.
    /// The scope is entered only when persistent records require processing.
    /// # C: O(orphans)
    pub(crate) fn finish_orphan_recovery_scoped<S: OrphanRecoveryScope>(&self, read_only: bool,
        scope: &mut S) -> Result<(), MountError>
    {
        if !self.orphan_recovery_eligible(read_only)? { return Ok(()); }
        let entries = if self.sb.feature_compat & COMPAT_ORPHAN_FILE != 0 {
            self.orphan_file_entries()?
        } else {
            alloc::vec::Vec::new()
        };
        if self.read_sb_last_orphan()? != 0 || !entries.is_empty() {
            scope.begin();
            let recovery = self.orphan_cleanup(Some(&entries));
            let teardown = scope.finish();
            if let Err(error) = recovery {
                if let Err(teardown_error) = teardown {
                    crate::rootfs::fserror::report_mount(self, teardown_error);
                }
                return Err(error);
            }
            teardown?;
        }
        self.finish_orphan_recovery_marker(read_only)
    }

    /// Recheck the medium and live filesystem before publishing a writable remount.
    /// # C: O(orphan blocks + superblock)
    pub(crate) fn admit_writable_remount(&self, ext3: bool) -> vfs::KResult<()> {
        use vfs::VfsError::{Einval, Eio, Erofs};
        if self.dev.is_read_only() { return Err(Erofs); }
        let bytes = self.read_meta_byte_range(self.superblock_offset(), SUPERBLOCK_LEN).map_err(|_| Eio)?;
        let sb = crate::superblock::Superblock::parse(&bytes).map_err(|_| Eio)?;
        if !crate::csum::verify_superblock_csum(&sb, &bytes) { return Err(Eio); }
        if sb.feature_ro_compat & !crate::superblock::SUPPORTED_RO_COMPAT != 0 { return Err(Erofs); }
        if ext3 {
            Self::mount_defaults(&*self.dev, Some(false), self.superblock_offset())
                .map_err(|_| Erofs)?;
        }
        if (self.behaviour().noload && sb.feature_incompat & INCOMPAT_RECOVER != 0)
            || self.read_sb_last_orphan().map_err(|_| Eio)? != 0
            || (sb.feature_compat & crate::superblock::COMPAT_ORPHAN_FILE != 0
                && !self.orphan_file_entries().map_err(|_| Eio)?.is_empty()) { return Err(Einval); }
        Ok(())
    }

    /// Advertise recovery on journalled mounts, or clear validity on direct-write
    /// mounts. Record the mount count and time before writers enter. # C: O(SB I/O)
    pub fn mark_state_dirty(&self) -> Result<(), MountError> {
        self.write_state(Transition::Mount)
    }

    /// Checkpoint outstanding transactions, restore mount-time validity and
    /// persist the final filesystem state. # C: O(checkpoint + SB I/O)
    pub fn mark_state_clean(&self) -> Result<(), MountError> {
        self.write_state(Transition::Unmount)
    }
}

fn set_feature(sb: &mut [u8], offset: usize, flag: u32, enabled: bool) {
    let field = &mut sb[offset..offset + 4];
    let old = u32::from_le_bytes((&*field).try_into().unwrap());
    field.copy_from_slice(&(if enabled { old | flag } else { old & !flag }).to_le_bytes());
}
