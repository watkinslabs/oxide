// Cursor-advancing vectored writes. One admission/locking owner serves both
// kernel-owned buffers and deferred-copy sources.

extern crate alloc;
use alloc::vec::Vec;

use core::sync::atomic::Ordering;

use crate::file_ops::WriteSource;
use crate::types::{KResult, OpenFlags, VfsError};

use super::{fire_write_hook, File, Fmode};

impl File {
    /// Shared `writev` admission and cursor ownership. `dispatch` receives the
    /// aggregate prefix admitted by the filesystem size limit. # C: backend
    fn write_iter_common<F>(&self, requested: usize, _trace: &'static [u8], dispatch: F)
        -> KResult<usize>
    where F: FnOnce(u64, usize, bool) -> KResult<usize> {
        if !self.f_mode.contains(Fmode::WRITE) { return Err(VfsError::Ebadf); }
        if self.mnt_readonly() {
            #[cfg(feature = "debug-mnt")]
            self.trace_write_erofs(_trace);
            return Err(VfsError::Erofs);
        }
        let sbw = self.file_start_write()?;
        let f = self.flags();
        let nonblock = f.contains(OpenFlags::O_NONBLOCK);
        let pos_guard = if self.atomic_pos() { Some(self.f_pos_lock.lock()) } else { None };
        let is_append = f.contains(OpenFlags::O_APPEND);
        let append_guard = if is_append && self.atomic_pos() { Some(self.inode.inode_lock()) } else { None };
        let base = if is_append { self.inode.size() } else { self.pos.load(Ordering::Acquire) };
        let admitted = if requested == 0 { 0 } else {
            self.write_limit_after_start(&sbw, base, requested)?
        };
        let total = if admitted == 0 { 0 } else { dispatch(base, admitted, nonblock)? };
        if self.f_op.write_advances_pos() { self.pos.store(base + total as u64, Ordering::Release); }
        drop(append_guard);
        drop(pos_guard);
        if total > 0 {
            self.file_update_time_on(sbw.superblock());
            fire_write_hook(&self.inode, &self.dentry);
            self.generic_write_sync(base + total as u64, total, crate::file::SyncMode::default())?;
        }
        Ok(total)
    }

    /// Kernel-buffer `writev` path. One backend call retains the complete
    /// transaction boundary and advances the cursor once. # C: O(sum lens)
    pub fn write_iter(&self, bufs: &[&[u8]]) -> KResult<usize> {
        let requested = bufs.iter().try_fold(0usize, |sum, buf| sum.checked_add(buf.len()))
            .ok_or(VfsError::Einval)?;
        self.write_iter_common(requested, b"write_iter", |base, admitted, nonblock| {
            let mut left = admitted;
            let mut capped: Vec<&[u8]> = Vec::with_capacity(bufs.len());
            for buf in bufs {
                if left == 0 { break; }
                let take = core::cmp::min(left, buf.len());
                if take != 0 { capped.push(&buf[..take]); left -= take; }
            }
            self.f_op.write_iter_file(self, base, &capped, nonblock)
        })
    }

    /// Deferred-copy `writev` path. The backend decides whether payload bytes
    /// are needed; discard iterators advance without materialisation. # C: backend
    pub fn write_source(&self, source: &mut dyn WriteSource) -> KResult<usize> {
        let requested = source.remaining();
        self.write_iter_common(requested, b"write_source", |base, admitted, nonblock| {
            self.f_op.write_source_file(self, base, source, admitted, nonblock)
        })
    }
}
