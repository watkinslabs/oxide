extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::types::{KResult, OpenFlags, VfsError};

use super::model::{FD_TABLE_MAX, FdTable, FdTableInner, WORD_BITS, bit_mask, sane_fdtable_words, word_idx};

impl FdTable {
    pub fn count(&self) -> usize {
        let g = self.inner.lock();
        g.open_fds.iter().zip(&g.reserved)
            .map(|(open, reserved)| (open & !reserved).count_ones() as usize).sum()
    }
    pub fn capacity(&self) -> usize { self.inner.lock().capacity }
    pub fn live_fds(&self) -> Vec<i32> {
        let g = self.inner.lock();
        let mut v = Vec::with_capacity(g.open_fds.iter().map(|w| w.count_ones() as usize).sum());
        for (wi, word) in g.open_fds.iter().copied().enumerate() {
            let mut bits = word;
            while bits != 0 {
                let b = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let fd = wi * WORD_BITS + b;
                if fd < g.capacity && !g.is_reserved(fd) { v.push(fd as i32); }
            }
        }
        v
    }
    pub fn alloc(&self, file: crate::FileRef) -> KResult<i32> { self.alloc_limit(file, FD_TABLE_MAX) }
    pub fn alloc_limit(&self, file: crate::FileRef, limit: usize) -> KResult<i32> {
        #[cfg(feature = "debug-fdlife")]
        let object = file.identity() as u64;
        let max = if limit < FD_TABLE_MAX { limit } else { FD_TABLE_MAX };
        let result = {
            let mut g = self.inner.lock();
            let fd = g.alloc_fd_below(0, max)?;
            self.publish(fd as usize, file);
            Ok(fd)
        };
        #[cfg(feature = "debug-fdlife")]
        if let Ok(fd) = result { super::debug::record_object(self, super::debug::OP_ALLOC, fd, -1, object); }
        result
    }
    /// Reserve and publish one file with descriptor flags in one critical section. # C: O(fd words)
    pub fn install_limit(&self, file: crate::FileRef, flags: OpenFlags, limit: usize) -> KResult<i32> {
        #[cfg(feature = "debug-fdlife")]
        let object = file.identity() as u64;
        let max = if limit < FD_TABLE_MAX { limit } else { FD_TABLE_MAX };
        let cloexec = flags.contains(OpenFlags::O_CLOEXEC);
        let result = {
            let mut g = self.inner.lock();
            let fd = g.alloc_fd_flags_below(0, max, cloexec)?;
            self.publish(fd as usize, file);
            Ok(fd)
        };
        #[cfg(feature = "debug-fdlife")]
        if let Ok(fd) = result { super::debug::record_object(self, super::debug::OP_ALLOC, fd, cloexec as i32, object); }
        result
    }
    pub fn get_unused_fd_flags(&self, flags: OpenFlags, limit: usize) -> KResult<i32> {
        let max = if limit < FD_TABLE_MAX { limit } else { FD_TABLE_MAX };
        let cloexec = flags.contains(OpenFlags::O_CLOEXEC);
        let result = self.inner.lock().reserve_fd_below(0, max, cloexec);
        #[cfg(feature = "debug-fdlife")]
        if let Ok(fd) = result { super::debug::record(self, super::debug::OP_RESERVE, fd, cloexec as i32); }
        result
    }
    /// Reserve, copy out, then publish one received file descriptor. # C: O(fd-table words + copyout)
    pub fn scm_install_fd<F>(&self, file: crate::FileRef, flags: OpenFlags, limit: usize, copyout: F) -> KResult<i32>
    where F: FnOnce(i32) -> KResult<()> {
        let fd = self.get_unused_fd_flags(flags, limit)?;
        if let Err(e) = copyout(fd) {
            self.put_unused_fd(fd);
            return Err(e);
        }
        crate::file::fire_clone_hook(&file);
        self.fd_install(fd, file);
        Ok(fd)
    }
    pub fn fd_install(&self, fd: i32, file: crate::FileRef) {
        hal::kassert!(self.try_fd_install(fd, file).is_ok(), "fd_install: reservation must remain live until publication");
    }
    /// Publish into a live reservation or report concurrent cancellation. # C: O(1)
    pub fn try_fd_install(&self, fd: i32, file: crate::FileRef) -> KResult<()> {
        if fd < 0 { return Err(VfsError::Ebadf); }
        let i = fd as usize;
        let mut g = self.inner.lock();
        if !g.is_open(i) || !g.is_reserved(i) {
            return Err(VfsError::Ebadf);
        }
        #[cfg(feature = "debug-fdlife")]
        let object = file.identity() as u64;
        g.set_reserved(i, false);
        self.publish(i, file);
        #[cfg(feature = "debug-fdlife")]
        super::debug::record_object(self, super::debug::OP_INSTALL, fd, -1, object);
        Ok(())
    }
    pub fn put_unused_fd(&self, fd: i32) {
        if fd < 0 { return; }
        let i = fd as usize;
        let mut g = self.inner.lock();
        if g.is_open(i) && g.is_reserved(i) {
            g.set_open(i, false);
            g.set_cloexec_bit(i, false);
            g.set_reserved(i, false);
            #[cfg(feature = "debug-fdlife")]
            super::debug::record(self, super::debug::OP_CANCEL, fd, -1);
        }
    }
    pub fn get(&self, fd: i32) -> KResult<crate::FileRef> {
        if fd < 0 { return Err(VfsError::Ebadf); }
        let i = fd as usize;
        let _rcu = sync::rcu_read_lock();
        let raw = self.slots.get(i).map(|slot| slot.load(core::sync::atomic::Ordering::Acquire))
            .unwrap_or(core::ptr::null_mut());
        if raw.is_null() { return Err(VfsError::Ebadf); }
        // SAFETY: slot replacement retains the published Arc through this grace period.
        unsafe { Arc::increment_strong_count(raw); Ok(Arc::from_raw(raw)) }
    }
    /// Remove and flush a descriptor; final internal release may be deferred.
    /// # C: O(N_records)
    pub fn close(&self, fd: i32) -> KResult<()> {
        let file = self.take_for_close(fd)?;
        super::close::filp_close(super::close::files_owner(self), file)
    }

    /// The close syscall finishes its final release before returning.
    /// # Ctx: sleepable process context, no descriptor-table lock
    /// # C: O(N_records + final filesystem release)
    pub fn close_sync(&self, fd: i32) -> KResult<()> {
        let file = self.take_for_close(fd)?;
        super::close::filp_close_sync(super::close::files_owner(self), file)
    }

    fn take_for_close(&self, fd: i32) -> KResult<crate::FileRef> {
        if fd < 0 { return Err(VfsError::Ebadf); }
        let i = fd as usize;
        let removed = {
            let mut g = self.inner.lock();
            match self.take_published(i) {
                Some(f) => {
                    g.set_open(i, false);
                    g.set_cloexec_bit(i, false);
                    Some(f)
                }
                _ => return Err(VfsError::Ebadf),
            }
        };
        let removed = removed.map(|file| self.retire(file));
        #[cfg(feature = "debug-fdlife")]
        super::debug::record_object(self, super::debug::OP_CLOSE, fd, -1,
            removed.as_ref().map_or(0, |f| f.identity() as u64));
        removed.ok_or(VfsError::Ebadf)
    }
    pub fn dup(&self, fd: i32) -> KResult<i32> {
        self.dup_limit(fd, FD_TABLE_MAX)
    }
    pub fn dup_limit(&self, fd: i32, limit: usize) -> KResult<i32> {
        let f = self.get(fd)?;
        let n = self.alloc_limit(Arc::clone(&f), limit)?;
        crate::file::fire_clone_hook(&f);
        #[cfg(feature = "debug-fdlife")]
        super::debug::record_object(self, super::debug::OP_DUP, fd, n, f.identity() as u64);
        Ok(n)
    }
    pub fn dup_min(&self, fd: i32, min: i32) -> KResult<i32> {
        self.dup_min_limit(fd, min, FD_TABLE_MAX)
    }
    pub fn dup_min_limit(&self, fd: i32, min: i32, limit: usize) -> KResult<i32> {
        let f = self.get(fd)?;
        self.dup_file_min_limit(&f, min, false, limit)
    }
    /// Install the exact pinned file at the lowest descriptor at or above `min`. # C: O(fd words)
    pub fn dup_file_min_limit(&self, file: &crate::FileRef, min: i32, cloexec: bool, limit: usize) -> KResult<i32> {
        let max = if limit < FD_TABLE_MAX { limit } else { FD_TABLE_MAX };
        if min < 0 || min as usize >= max { return Err(VfsError::Einval); }
        let n = {
            let mut g = self.inner.lock();
            let fd = g.alloc_fd_flags_below(min as usize, max, cloexec)?;
            self.publish(fd as usize, Arc::clone(file));
            fd
        };
        crate::file::fire_clone_hook(file);
        #[cfg(feature = "debug-fdlife")]
        super::debug::record_object(self, super::debug::OP_DUP, min, n, file.identity() as u64);
        Ok(n)
    }
    pub fn dup2(&self, old_fd: i32, new_fd: i32) -> KResult<i32> {
        self.dup2_limit(old_fd, new_fd, FD_TABLE_MAX)
    }
    pub fn dup2_limit(&self, old_fd: i32, new_fd: i32, limit: usize) -> KResult<i32> {
        if old_fd < 0 || new_fd < 0 || (new_fd as usize) >= FD_TABLE_MAX { return Err(VfsError::Ebadf); }
        if old_fd == new_fd {
            self.get(old_fd)?;
            return Ok(new_fd);
        }
        let max = if limit < FD_TABLE_MAX { limit } else { FD_TABLE_MAX };
        if (new_fd as usize) >= max { return Err(VfsError::Ebadf); }
        let f = self.get(old_fd)?;
        let nf = new_fd as usize;
        let replaced = {
            let mut g = self.inner.lock();
            g.ensure_capacity(nf);
            if g.is_reserved(nf) { return Err(VfsError::Ebusy); }
            let old = self.replace_published(nf, Arc::clone(&f));
            g.set_open(nf, true);
            g.set_cloexec_bit(nf, false);
            g.set_reserved(nf, false);
            old
        };
        crate::file::fire_clone_hook(&f);
        // Linux `do_dup2`: a replaced occupant leaves the descriptor table, so
        // it runs the full `filp_close(tofree, files)` — record-lock release
        // included, not a bare fput.
        if let Some(old) = replaced { let _ = super::close::filp_close(super::close::files_owner(self), self.retire(old)); }
        #[cfg(feature = "debug-fdlife")]
        super::debug::record_object(self, super::debug::OP_DUP2, old_fd, new_fd, f.identity() as u64);
        Ok(new_fd)
    }
    pub fn dup3(&self, old_fd: i32, new_fd: i32, flags: OpenFlags) -> KResult<i32> {
        self.dup3_limit(old_fd, new_fd, flags, FD_TABLE_MAX)
    }
    pub fn dup3_limit(&self, old_fd: i32, new_fd: i32, flags: OpenFlags, limit: usize) -> KResult<i32> {
        if flags.bits() & !OpenFlags::O_CLOEXEC.bits() != 0 { return Err(VfsError::Einval); }
        if old_fd == new_fd { return Err(VfsError::Einval); }
        if new_fd < 0 || (new_fd as usize) >= FD_TABLE_MAX { return Err(VfsError::Ebadf); }
        let max = if limit < FD_TABLE_MAX { limit } else { FD_TABLE_MAX };
        if (new_fd as usize) >= max { return Err(VfsError::Ebadf); }
        let f = self.get(old_fd)?;
        let cloexec = flags.contains(OpenFlags::O_CLOEXEC);
        let nf = new_fd as usize;
        let replaced = {
            let mut g = self.inner.lock();
            g.ensure_capacity(nf);
            if g.is_reserved(nf) { return Err(VfsError::Ebusy); }
            let old = self.replace_published(nf, Arc::clone(&f));
            g.set_open(nf, true);
            g.set_cloexec_bit(nf, cloexec);
            g.set_reserved(nf, false);
            old
        };
        crate::file::fire_clone_hook(&f);
        // Linux `do_dup2`: a replaced occupant leaves the descriptor table, so
        // it runs the full `filp_close(tofree, files)` — record-lock release
        // included, not a bare fput.
        if let Some(old) = replaced { let _ = super::close::filp_close(super::close::files_owner(self), self.retire(old)); }
        #[cfg(feature = "debug-fdlife")]
        super::debug::record_object(self, super::debug::OP_DUP3, old_fd, new_fd, f.identity() as u64);
        Ok(new_fd)
    }
    /// Linux `replace_fd`: publish `file` AT `new_fd`, closing whatever
    /// occupied it. Unlike [`FdTable::dup3_limit`] the source is an open file
    /// description rather than another descriptor, which is what a descriptor
    /// handed over from outside this table needs. # C: O(1)
    pub fn replace_fd(&self, new_fd: i32, file: crate::FileRef, flags: OpenFlags, limit: usize)
        -> KResult<i32>
    {
        if flags.bits() & !OpenFlags::O_CLOEXEC.bits() != 0 { return Err(VfsError::Einval); }
        if new_fd < 0 || (new_fd as usize) >= FD_TABLE_MAX { return Err(VfsError::Ebadf); }
        let max = if limit < FD_TABLE_MAX { limit } else { FD_TABLE_MAX };
        if (new_fd as usize) >= max { return Err(VfsError::Ebadf); }
        let cloexec = flags.contains(OpenFlags::O_CLOEXEC);
        let nf = new_fd as usize;
        let replaced = {
            let mut g = self.inner.lock();
            g.ensure_capacity(nf);
            if g.is_reserved(nf) { return Err(VfsError::Ebusy); }
            let old = self.replace_published(nf, Arc::clone(&file));
            g.set_open(nf, true);
            g.set_cloexec_bit(nf, cloexec);
            g.set_reserved(nf, false);
            old
        };
        crate::file::fire_clone_hook(&file);
        // A replaced occupant leaves the descriptor table, so it takes the
        // full close path — record-lock release included — not a bare put.
        if let Some(old) = replaced {
            let _ = super::close::filp_close(super::close::files_owner(self), self.retire(old));
        }
        Ok(new_fd)
    }
    pub fn set_cloexec(&self, fd: i32, on: bool) -> KResult<()> {
        if fd < 0 { return Err(VfsError::Ebadf); }
        let mut g = self.inner.lock();
        let i = fd as usize;
        if g.is_open(i) && !g.is_reserved(i) {
            g.set_cloexec_bit(i, on);
            #[cfg(feature = "debug-fdlife")]
            super::debug::record(self, super::debug::OP_SET_CLOEXEC, fd, i32::from(on));
            Ok(())
        } else { Err(VfsError::Ebadf) }
    }
    pub fn cloexec(&self, fd: i32) -> KResult<bool> {
        if fd < 0 { return Err(VfsError::Ebadf); }
        let g = self.inner.lock();
        let i = fd as usize;
        if g.is_open(i) && !g.is_reserved(i) { Ok(g.get_cloexec(i)) } else { Err(VfsError::Ebadf) }
    }
    pub fn fork_clone(&self) -> Self {
        let g = self.inner.lock();
        let words = sane_fdtable_words(&g.open_fds);
        let nfiles = words * WORD_BITS;
        let cloned = Self::new();
        for fd in 0..nfiles {
            if let Some(f) = self.clone_slot_locked(fd) {
                crate::file::fire_clone_hook(&f);
                cloned.publish(fd, f);
            }
        }
        *cloned.inner.lock() = FdTableInner {
            capacity: nfiles,
            open_fds: g.open_fds[..words].iter().zip(&g.reserved[..words])
                .map(|(open, reserved)| open & !reserved).collect(),
            cloexec: g.cloexec[..words].iter().zip(&g.reserved[..words])
                .map(|(flags, reserved)| flags & !reserved).collect(),
            reserved: alloc::vec![0; words],
        };
        cloned
    }
    pub fn fork_clone_close_range(&self, first: u32, last: u32, cloexec_only: bool) -> Self {
        let g = self.inner.lock();
        let words = sane_fdtable_words(&g.open_fds);
        let nfiles = words * WORD_BITS;
        let cloned = Self::new();
        let mut open_fds = g.open_fds[..words].to_vec();
        let mut cloexec = g.cloexec[..words].to_vec();
        for wi in 0..words {
            open_fds[wi] &= !g.reserved[wi];
            cloexec[wi] &= !g.reserved[wi];
        }
        for fd in 0..nfiles {
            if g.is_reserved(fd) { continue; }
            let in_range = (fd as u64) >= first as u64 && (fd as u64) <= last as u64;
            if in_range && !cloexec_only {
                open_fds[word_idx(fd)] &= !bit_mask(fd);
                cloexec[word_idx(fd)] &= !bit_mask(fd);
                continue;
            }
            if let Some(f) = self.clone_slot_locked(fd) {
                crate::file::fire_clone_hook(&f);
                cloned.publish(fd, f);
            }
            if in_range && cloexec_only { cloexec[word_idx(fd)] |= bit_mask(fd); }
        }
        *cloned.inner.lock() = FdTableInner {
            capacity: nfiles, open_fds, cloexec, reserved: alloc::vec![0; words],
        };
        cloned
    }
    pub fn close_on_exec(&self) {
        let removed = {
            let mut g = self.inner.lock();
            let mut removed: Vec<crate::FileRef> = Vec::new();
            for wi in 0..g.cloexec.len() {
                let mut bits = g.cloexec[wi];
                while bits != 0 {
                    let b = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    let fd = wi * WORD_BITS + b;
                    if g.is_reserved(fd) { continue; }
                    #[cfg(feature = "debug-fdlife")]
                    let object = self.clone_slot_locked(fd).map_or(0, |f| f.identity() as u64);
                    if let Some(f) = self.take_published(fd) { removed.push(f); }
                    g.set_open(fd, false);
                    #[cfg(feature = "debug-fdlife")]
                    super::debug::record_object(self, super::debug::OP_CLOSE_EXEC, fd as i32, -1, object);
                }
                g.cloexec[wi] &= g.reserved[wi];
            }
            removed
        };
        let owner = super::close::files_owner(self);
        for f in removed { let _ = super::close::filp_close(owner, self.retire(f)); }
    }
    pub fn close_range(&self, first: u32, last: u32, cloexec_only: bool) {
        let removed = {
            let mut g = self.inner.lock();
            let mut removed: Vec<crate::FileRef> = Vec::new();
            let start_word = word_idx(first as usize);
            for wi in start_word..g.open_fds.len() {
                let mut bits = g.open_fds[wi];
                while bits != 0 {
                    let b = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    let fd = wi * WORD_BITS + b;
                    if (fd as u64) < first as u64 || (fd as u64) > last as u64 { continue; }
                    if g.is_reserved(fd) { continue; }
                    if cloexec_only {
                        g.set_cloexec_bit(fd, true);
                    } else {
                        if let Some(f) = self.take_published(fd) { removed.push(f); }
                        g.set_open(fd, false);
                        g.set_cloexec_bit(fd, false);
                        #[cfg(feature = "debug-fdlife")]
                        super::debug::record(self, super::debug::OP_CLOSE_RANGE, fd as i32, -1);
                    }
                }
            }
            removed
        };
        let owner = super::close::files_owner(self);
        for f in removed { let _ = super::close::filp_close(owner, self.retire(f)); }
    }
}
