//! Filesystem failure disposition and the volume's single error-history owner.
use core::sync::atomic::{AtomicBool, Ordering};
use crate::errstat::{ErrEvent, ErrRecord};
use crate::mount_opts::ErrorsPolicy;
use crate::{Mount, MountError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ErrorPhase { Metadata, Journal, Checkpoint, Cleanup }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ErrorDisposition { Recoverable, Policy, Abort }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ErrorAction { KeepGoing, StopWriting, Halt }

static WARNED_ON_ERROR: AtomicBool = AtomicBool::new(false);
const NS_PER_SEC: u64 = 1_000_000_000;
const MAX_ERROR_REPORT_SEC: u32 = 365 * 24 * 60 * 60;

/// The normal mount policy; forced abort overrides only continuation. # C: O(1)
pub(crate) fn action_for(policy: ErrorsPolicy) -> ErrorAction {
    match policy { ErrorsPolicy::Continue => ErrorAction::KeepGoing,
        ErrorsPolicy::RemountRo => ErrorAction::StopWriting, ErrorsPolicy::Panic => ErrorAction::Halt }
}

/// Structural errors can be recognized without an operation phase. I/O errors
/// require the producer's explicit disposition. # C: O(1)
pub(crate) fn is_inconsistency(error: &MountError) -> bool {
    use crate::dir::DirError;
    use crate::InodeError;
    matches!(error, MountError::CorruptExtentTree | MountError::BadChecksum
        | MountError::MmpBadMagic | MountError::MmpBadChecksum | MountError::MmpInvalidBlock
        | MountError::Inode(InodeError::BadExtentMagic | InodeError::TooManyExtents)
        | MountError::Superblock(_) | MountError::Gdt(_)
        | MountError::Dir(DirError::Short | DirError::BadRecLen | DirError::Overrun | DirError::BadNameLen)
        | MountError::DoubleFree | MountError::BadBlock)
}

/// Shared errno encoding for the thin VFS adapters. # C: O(1)
pub(crate) fn vfs_errno(error: MountError) -> vfs::VfsError {
    use vfs::VfsError as V;
    match error {
        MountError::NoSpace | MountError::DirFull => V::Enospc,
        MountError::Dir(crate::dir::DirError::Exists) => V::Eexist,
        MountError::ReadOnly | MountError::JournalAborted => V::Erofs,
        MountError::ForcedShutdown => V::Eio,
        MountError::MultipleMount | MountError::ResizeBusy => V::Ebusy,
        MountError::MountInterrupted => V::Etimedout,
        MountError::MmpBadMagic => V::Euclean,
        MountError::MmpBadChecksum => V::Ebadmsg,
        MountError::MmpInvalidBlock => V::Einval,
        MountError::NoMemory => V::Enomem,
        MountError::NotDir => V::Enotdir,
        MountError::Inode(crate::InodeError::BadLen) | MountError::UnsupportedFeature => V::Einval,
        MountError::Fscrypt(error) => V::from_posix_errno(error.errno().as_i32()),
        MountError::NotFound | MountError::DepthUnsupported | MountError::ExtentTreeFull | MountError::NotExtents => V::Eopnotsupp,
        MountError::Quota(error) => error,
        _ => V::Eio,
    }
}

/// Errno for a directory-entry search that named the object of a namespace
/// operation (`unlink`, `rmdir`, `rename` source). An absent entry is `ENOENT`
/// — the missing-name answer of the ext4 namespace operations — never the
/// unsupported-layout `EOPNOTSUPP` that `vfs_errno` gives an unresolved block
/// mapping. # C: O(1)
pub(crate) fn dir_entry_errno(error: MountError) -> vfs::VfsError {
    if error == MountError::NotFound { vfs::VfsError::Enoent } else { vfs_errno(error) }
}

impl Mount {
    /// Publish the one journal-aborted state and wake every admission waiter.
    /// All abort causes converge here; no caller owns a shadow shutdown bit.
    /// # C: O(1) + waiters
    fn abort_journal(&self) {
        self.journal_aborted.store(true, Ordering::Release);
        self.batch_wait.wake_all();
    }

    /// Linux's `data_err=` is consulted only at file-data write completion.
    /// It does not turn ordinary read errors or metadata errors into aborts.
    /// # C: O(1)
    pub(crate) fn data_write_error(&self, error: MountError) -> MountError {
        if self.has_data_journal() && error == MountError::BlockIo
            && self.behaviour().data_error == crate::mount_opts::DataErrorPolicy::Abort {
            self.abort_journal();
        }
        error
    }

    /// Apply the explicit `abort` remount action after every other requested
    /// transition has succeeded, matching ext4's last-step shutdown ordering.
    /// # C: O(1)
    pub(crate) fn force_journal_abort(&self) { self.abort_journal(); }

    /// Decide at the failing owner before its journal handle stops. No I/O,
    /// worker wait, state-spinlock or err-spinlock may span this call. A valid
    /// recovery anchor may retain a recoverable cleanup error; a lost owner
    /// must explicitly request Abort before publication can proceed.
    /// # C: O(1) + error notification subscribers
    pub(crate) fn filesystem_error(&self, error: MountError, phase: ErrorPhase, disposition: ErrorDisposition) -> MountError {
        if disposition == ErrorDisposition::Recoverable { return error; }
        let behaviour = self.behaviour();
        let action = action_for(behaviour.errors);
        if disposition == ErrorDisposition::Abort || action != ErrorAction::KeepGoing {
            self.abort_journal();
        }
        self.record_error(&error);
        if self.allow_error_log() {
            klog::write_raw(match phase { ErrorPhase::Metadata => b"EXT4-fs error: metadata\n",
                ErrorPhase::Journal => b"EXT4-fs error: journal\n", ErrorPhase::Checkpoint => b"EXT4-fs error: checkpoint\n",
                ErrorPhase::Cleanup => b"EXT4-fs error: cleanup\n" });
        }
        #[cfg(any(feature = "debug-boot", feature = "debug-eio"))]
        {
            klog::write_raw(match phase { ErrorPhase::Metadata => b"[EXT4-ERROR metadata]",
                ErrorPhase::Journal => b"[EXT4-ERROR journal]", ErrorPhase::Checkpoint => b"[EXT4-ERROR checkpoint]",
                ErrorPhase::Cleanup => b"[EXT4-ERROR cleanup]" });
        }
        #[cfg(not(any(feature = "debug-boot", feature = "debug-eio")))]
        let _ = phase;
        vfs::fire_fs_error(self.vfs_superblock().map_or(0, |sb| sb.s_dev), None, vfs_errno(error) as i32);
        if behaviour.warn_on_error {
            klog::warn::warn_on_once(true, &WARNED_ON_ERROR, "ext4: filesystem error on warn_on_error mount");
        }
        if action == ErrorAction::Halt {
            // Linux commits the error record before errors=panic halts the
            // machine.  The normal worker cannot run after this point, and an
            // aborted journal cannot safely carry the update, so publish only
            // the protected superblock error region through its direct owner.
            self.persist_error_history_before_halt();
            hal::kassert!(false, "ext4: panic forced after filesystem error");
        }
        error
    }

    /// Record a real filesystem event; pending persistence is independent of
    /// normal/remount read-only flags and never supplies another history.
    /// # C: O(1)
    pub(crate) fn record_error(&self, error: &MountError) {
        let seconds = vfs::inode_times::realtime_now_ns() / NS_PER_SEC;
        let first = {
            let mut record = self.err.lock();
            let first = record.count == 0;
            record.record(ErrEvent { time_secs: seconds, ino: 0, block: 0,
                errcode: crate::errstat::code_for(error) });
            first
        };
        self.error_record_dirty.store(true, Ordering::Release);
        if first { crate::commit_timer::ensure_error_report(self); }
    }

    /// Snapshot the sole error-history owner. # C: O(1)
    pub fn error_record(&self) -> ErrRecord { *self.err.lock() }

    /// Seconds between periodic error-history reports; zero disables them. # C: O(1)
    pub fn err_report_sec(&self) -> u32 {
        self.err_report_sec.load(Ordering::Relaxed)
    }

    /// Replace and reschedule the periodic error-history interval. # C: O(N mounts)
    pub fn set_err_report_sec(&self, seconds: u32) -> vfs::KResult<()> {
        self.set_err_report_sec_at(seconds, timekeeper::monotonic_ns())
    }

    pub(crate) fn set_err_report_sec_at(&self, seconds: u32, now_ns: u64) -> vfs::KResult<()> {
        if seconds > MAX_ERROR_REPORT_SEC { return Err(vfs::VfsError::Einval); }
        // SAFETY: the interval-changing caller is process context and holds no filesystem lock.
        let _active = unsafe { self.error_report_active.lock() };
        let previous = self.err_report_sec.swap(seconds, Ordering::AcqRel);
        if previous != seconds {
            crate::commit_timer::reschedule_error_report_at(self, seconds, now_ns);
            self.error_report_generation.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }

    pub(crate) fn report_error_history(&self) {
        let record = self.error_record();
        if record.count != 0 { self.message_error_report(record); }
    }

    /// Persist pending history from the existing background/lifecycle owner.
    /// Active mutation handles defer this work; no error callback waits for its
    /// own handle. Dirty is taken BEFORE the snapshot so concurrent errors
    /// leave the next persistence request visible.
    /// # C: O(superblock + pending transaction I/O)
    pub(crate) fn flush_error_history(&self) -> Result<(), MountError> {
        if !self.error_record_dirty.load(Ordering::Acquire) || self.dev.is_read_only() || self.current_handle() { return Ok(()); }
        let Some(_publisher) = self.begin_journal_commit() else { return Ok(()); };
        // Error persistence only owns the recorded history and staged metadata.
        // It cannot create allocation work by flushing unrelated dirty files.
        let _updates = self.lock_journal_updates();
        if !self.error_record_dirty.swap(false, Ordering::AcqRel) { return Ok(()); }
        let record = self.error_record();
        let result = if self.journal_aborted.load(Ordering::Acquire) { self.persist_error_history_direct(record) }
            else { (|| {
                self.commit_batch_inner()?;
                self.checkpoint_pending()?;
                let handle = self.begin_sealed_journal(crate::JournalCredits::new(1, 0))?;
                let stamped = self.metadata_modify_ranges(&[(self.superblock_offset(), crate::superblock::SUPERBLOCK_LEN)],
                    |_, bytes| self.stamp_error_history(bytes, record));
                drop(handle);
                stamped?;
                self.commit_batch_inner()?;
                self.checkpoint_pending()
            })() };
        if result.is_err() { self.error_record_dirty.store(true, Ordering::Release); }
        result
    }

    fn stamp_error_history(&self, bytes: &mut [u8], record: ErrRecord) -> Result<(), MountError> {
        record.write_to(bytes)?;
        let offset = crate::superblock::SB_OFF_STATE;
        let state = u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap());
        bytes[offset..offset + 2].copy_from_slice(&(state | crate::superblock::EXT4_ERROR_FS).to_le_bytes());
        crate::csum::stamp_superblock_csum(&self.sb, bytes);
        Ok(())
    }

    /// An aborted transaction cannot publish its running_buffers while saving history.
    /// Patch the fresh home superblock under its canonical buffer writer and
    /// keep every recovery/state field other than the error bit intact.
    fn persist_error_history_direct(&self, record: ErrRecord) -> Result<(), MountError> {
        let bs = u64::from(self.sb.block_size);
        let superblock_offset = self.superblock_offset();
        let lba = superblock_offset / bs;
        let offset = (superblock_offset % bs) as usize;
        let _buffers = self.metadata_write_guards_for_lbas(&[lba]);
        let mut bytes = super::io::read_byte_range(&*self.dev, lba * bs, bs as usize)?;
        self.stamp_error_history(&mut bytes[offset..offset + crate::superblock::SUPERBLOCK_LEN], record)?;
        if self.behaviour().barrier { super::write_durable_block(&*self.dev, lba * bs, &bytes, sched::ioprio::DEFAULT)?; }
        else { super::io_write_byte_range(&*self.dev, lba * bs, &bytes)?; }
        self.publish_home_metadata(&[crate::jbd2::StagedBlock { target_lba: lba, data: bytes }]);
        Ok(())
    }

    /// Last synchronous chance to preserve the volume error record before an
    /// `errors=panic` halt.  Claim dirty before taking the snapshot so an
    /// independently arriving event remains pending, exactly like the normal
    /// lifecycle publisher.  Persistence failure cannot replace the panic.
    /// # C: O(one superblock I/O)
    fn persist_error_history_before_halt(&self) {
        if self.dev.is_read_only()
            || !self.error_record_dirty.swap(false, Ordering::AcqRel) {
            return;
        }
        if self.persist_error_history_direct(self.error_record()).is_err() {
            self.error_record_dirty.store(true, Ordering::Release);
        }
    }

    /// Journal replay must not roll a newer, separately persisted error region
    /// back to an older transaction's superblock bytes. The pre-replay history
    /// is already retained in err; no wall-clock ordering is involved.
    /// # C: O(1) metadata I/O
    pub(crate) fn restore_error_history_after_replay(&self) -> Result<(), MountError> {
        let record = self.error_record();
        if record.count == 0 && self.sb.mount_state & crate::superblock::EXT4_ERROR_FS == 0 { return Ok(()); }
        self.persist_error_history_direct(record)
    }
}

#[cfg(test)]
#[path = "errors/tests.rs"]
mod tests;
