//! Filesystem-wide ext4 ioctl operations owned by the mounted journal state.

use core::sync::atomic::Ordering;

use block::BlockRequest;
use crate::jbd2::{JournalLogReader, JournalSuperblock};
use crate::mount::{JournalBacking, Mount};

pub(crate) const CHECKPOINT_DISCARD: u32 = 1;
pub(crate) const CHECKPOINT_ZEROOUT: u32 = 2;
pub(crate) const CHECKPOINT_DRY_RUN: u32 = 4;
pub(crate) const CHECKPOINT_VALID: u32 = CHECKPOINT_DISCARD | CHECKPOINT_ZEROOUT
    | CHECKPOINT_DRY_RUN;
pub(crate) const SHUTDOWN_DEFAULT: u32 = 0;
pub(crate) const SHUTDOWN_LOGFLUSH: u32 = 1;
pub(crate) const SHUTDOWN_NOLOGFLUSH: u32 = 2;

impl Mount {
    /// Whether the one filesystem-wide forced-shutdown transition is live. # C: O(1)
    pub(crate) fn is_forced_shutdown(&self) -> bool {
        self.forced_shutdown.load(Ordering::Acquire)
    }

    /// Force shutdown with the requested journal-flush policy. # C: O(dirty filesystem)
    pub(crate) fn force_shutdown(&self, sb: &vfs::SuperBlock, mode: u32)
        -> vfs::KResult<()>
    {
        if mode > SHUTDOWN_NOLOGFLUSH { return Err(vfs::VfsError::Einval); }
        // SAFETY: ioctl execution is sleepable process context and holds no spinlock.
        let _control = unsafe { self.ioctl_control.lock() };
        if self.is_forced_shutdown() { return Ok(()); }
        match mode {
            SHUTDOWN_DEFAULT => {
                sb.freeze_super()?;
                self.forced_shutdown.store(true, Ordering::Release);
                let _ = sb.thaw_super();
            }
            SHUTDOWN_LOGFLUSH => {
                let _ = sb.sync_filesystem();
                self.forced_shutdown.store(true, Ordering::Release);
                self.force_journal_abort();
            }
            SHUTDOWN_NOLOGFLUSH => {
                self.forced_shutdown.store(true, Ordering::Release);
                self.force_journal_abort();
            }
            _ => return Err(vfs::VfsError::Einval),
        }
        self.opts.lock().behaviour.discard = false;
        self.batch_wait.wake_all();
        vfs::fire_fs_error(sb.s_dev, None, vfs::VfsError::Eio as i32);
        Ok(())
    }

    /// Flush the journal and optionally erase every log block except its superblock.
    /// # C: O(dirty filesystem + journal blocks)
    pub(crate) fn checkpoint_ioctl(&self, flags: u32) -> vfs::KResult<()> {
        if flags & !CHECKPOINT_VALID != 0
            || flags & CHECKPOINT_DISCARD != 0 && flags & CHECKPOINT_ZEROOUT != 0 {
            return Err(vfs::VfsError::Einval);
        }
        if matches!(self.journal_backing, JournalBacking::None) {
            return Err(vfs::VfsError::Enodev);
        }
        let journal = crate::journal::JournalLog::build(self).map_err(crate::mount::errors::vfs_errno)?;
        if flags & CHECKPOINT_DISCARD != 0 {
            let supported = journal.device().supports_discard()
                && journal.device().queue_limits().is_ok_and(|q| q.max_discard_sectors() != 0);
            if !supported { return Err(vfs::VfsError::Eopnotsupp); }
        }
        if flags & CHECKPOINT_DRY_RUN != 0 { return Ok(()); }
        // SAFETY: ioctl execution is sleepable process context and holds no spinlock.
        let _control = unsafe { self.ioctl_control.lock() };
        if self.is_forced_shutdown() { return Err(vfs::VfsError::Eio); }
        let _updates = self.lock_journal_updates();
        self.check_journal_writable().map_err(crate::mount::errors::vfs_errno)?;
        self.commit_batch_inner().map_err(crate::mount::errors::vfs_errno)?;
        self.checkpoint_pending().map_err(crate::mount::errors::vfs_errno)?;
        if flags & (CHECKPOINT_DISCARD | CHECKPOINT_ZEROOUT) == 0 { return Ok(()); }
        let bytes = journal.read_journal_block(0).map_err(|_| vfs::VfsError::Eio)?;
        let jsb = JournalSuperblock::parse(&bytes).map_err(|_| vfs::VfsError::Eio)?;
        self.erase_journal(&journal, jsb.first, jsb.maxlen, flags)
    }

    fn erase_journal(&self, journal: &crate::journal::JournalLog<'_>, first: u32,
        end: u32, flags: u32) -> vfs::KResult<()>
    {
        let fs_bs = u64::from(self.sb.block_size);
        let dev_bs = u64::from(journal.device().block_size());
        if dev_bs == 0 || fs_bs < dev_bs || !fs_bs.is_multiple_of(dev_bs) {
            return Err(vfs::VfsError::Eopnotsupp);
        }
        let sectors = fs_bs / dev_bs;
        let mut logical = first;
        while logical < end {
            let start = journal.map(logical).ok_or(vfs::VfsError::Eio)?;
            let mut blocks = 1u32;
            while logical + blocks < end
                && journal.map(logical + blocks) == Some(start + u64::from(blocks)) {
                blocks += 1;
            }
            let dev_start = start.checked_mul(sectors).ok_or(vfs::VfsError::Einval)?;
            let dev_blocks = u64::from(blocks).checked_mul(sectors)
                .and_then(|n| u32::try_from(n).ok()).ok_or(vfs::VfsError::Einval)?;
            let mut request = if flags & CHECKPOINT_DISCARD != 0 {
                BlockRequest::new_discard(dev_start, dev_blocks)
            } else {
                BlockRequest::new_write_zeroes(dev_start, dev_blocks, true)
            };
            match journal.device().submit_sync(&mut request) {
                Ok(()) => {}
                Err(block::BlockError::Eopnotsupp) if flags & CHECKPOINT_ZEROOUT != 0 => {
                    let zero = alloc::vec![0; self.sb.block_size as usize];
                    for jblk in logical..logical + blocks {
                        journal.write_journal_block(jblk, &zero)
                            .map_err(crate::mount::errors::vfs_errno)?;
                    }
                }
                Err(_) => return Err(vfs::VfsError::Eio),
            }
            logical += blocks;
        }
        Ok(())
    }
}
