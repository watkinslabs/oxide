extern crate alloc;

use alloc::vec::Vec;
use alloc::sync::Arc;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use sync::{FdTable as FdTableClass, Spinlock};

use crate::types::{KResult, VfsError};

pub const FD_TABLE_MAX: usize = 1024;
pub(super) const WORD_BITS: usize = 64;

#[inline]
pub(super) fn word_idx(fd: usize) -> usize { fd / WORD_BITS }
#[inline]
pub(super) fn bit_mask(fd: usize) -> u64 { 1u64 << (fd % WORD_BITS) }

pub(super) fn sane_fdtable_words(open_fds: &[u64]) -> usize {
    for wi in (0..open_fds.len()).rev() {
        if open_fds[wi] != 0 { return wi + 1; }
    }
    0
}

#[derive(Default)]
pub(super) struct FdTableInner {
    pub(super) capacity: usize,
    pub(super) open_fds: Vec<u64>,
    pub(super) cloexec:  Vec<u64>,
    pub(super) reserved: Vec<u64>,
}

impl FdTableInner {
    pub(super) fn ensure_capacity(&mut self, idx: usize) {
        self.capacity = self.capacity.max(idx + 1);
        let words = word_idx(idx) + 1;
        if self.open_fds.len() < words {
            self.open_fds.resize(words, 0);
            self.cloexec.resize(words, 0);
            self.reserved.resize(words, 0);
        }
    }
    pub(super) fn is_open(&self, fd: usize) -> bool {
        self.open_fds.get(word_idx(fd)).is_some_and(|w| w & bit_mask(fd) != 0)
    }
    pub(super) fn set_open(&mut self, fd: usize, on: bool) {
        let w = &mut self.open_fds[word_idx(fd)];
        if on { *w |= bit_mask(fd); } else { *w &= !bit_mask(fd); }
    }
    pub(super) fn set_cloexec_bit(&mut self, fd: usize, on: bool) {
        let w = &mut self.cloexec[word_idx(fd)];
        if on { *w |= bit_mask(fd); } else { *w &= !bit_mask(fd); }
    }
    pub(super) fn is_reserved(&self, fd: usize) -> bool {
        self.reserved.get(word_idx(fd)).is_some_and(|word| word & bit_mask(fd) != 0)
    }
    pub(super) fn set_reserved(&mut self, fd: usize, on: bool) {
        let word = &mut self.reserved[word_idx(fd)];
        if on { *word |= bit_mask(fd); } else { *word &= !bit_mask(fd); }
    }
    pub(super) fn get_cloexec(&self, fd: usize) -> bool {
        self.cloexec.get(word_idx(fd)).is_some_and(|w| w & bit_mask(fd) != 0)
    }
    pub(super) fn find_free_fd(&self, min: usize, max: usize) -> KResult<usize> {
        let mut fd = min;
        loop {
            if fd >= max { return Err(VfsError::Emfile); }
            let wi = word_idx(fd);
            if wi >= self.open_fds.len() { break; }
            let word = self.open_fds[wi];
            if word == u64::MAX { fd = (wi + 1) * WORD_BITS; continue; }
            let start = fd % WORD_BITS;
            let below = if start == 0 { 0 } else { (1u64 << start) - 1 };
            let cand = !word & !below;
            if cand == 0 { fd = (wi + 1) * WORD_BITS; continue; }
            fd = wi * WORD_BITS + cand.trailing_zeros() as usize;
            break;
        }
        if fd >= max { return Err(VfsError::Emfile); }
        Ok(fd)
    }
    pub(super) fn alloc_fd_flags_below(&mut self, min: usize, max: usize, cloexec: bool) -> KResult<i32> {
        let fd = self.find_free_fd(min, max)?;
        self.ensure_capacity(fd);
        self.set_open(fd, true);
        self.set_cloexec_bit(fd, cloexec);
        self.set_reserved(fd, false);
        Ok(fd as i32)
    }
    pub(super) fn alloc_fd_below(&mut self, min: usize, max: usize) -> KResult<i32> {
        self.alloc_fd_flags_below(min, max, false)
    }
    pub(super) fn reserve_fd_below(&mut self, min: usize, max: usize, cloexec: bool) -> KResult<i32> {
        let fd = self.find_free_fd(min, max)?;
        self.ensure_capacity(fd);
        self.set_open(fd, true);
        self.set_cloexec_bit(fd, cloexec);
        self.set_reserved(fd, true);
        Ok(fd as i32)
    }
}

pub struct FdTable {
    pub(super) inner: Spinlock<FdTableInner, FdTableClass>,
    pub(super) slots: alloc::boxed::Box<[AtomicPtr<crate::FileHandle>]>,
}

impl FdTable {
    pub fn new() -> Self {
        let slots = (0..FD_TABLE_MAX).map(|_| AtomicPtr::new(ptr::null_mut()))
            .collect::<Vec<_>>().into_boxed_slice();
        Self { inner: Spinlock::new(FdTableInner {
            capacity: 0, open_fds: Vec::new(), cloexec: Vec::new(), reserved: Vec::new(),
        }), slots }
    }

    pub(super) fn publish(&self, fd: usize, file: crate::FileRef) {
        let slot = &self.slots[fd];
        let raw = Arc::into_raw(file).cast_mut();
        let old = slot.swap(raw, Ordering::AcqRel);
        debug_assert!(old.is_null());
    }

    pub(super) fn replace_published(&self, fd: usize, file: crate::FileRef) -> Option<crate::FileRef> {
        let slot = self.slots.get(fd)?;
        let raw = Arc::into_raw(file).cast_mut();
        self.published_from_raw(slot.swap(raw, Ordering::AcqRel))
    }

    pub(super) fn take_published(&self, fd: usize) -> Option<crate::FileRef> {
        let slot = self.slots.get(fd)?;
        self.published_from_raw(slot.swap(ptr::null_mut(), Ordering::AcqRel))
    }

    fn published_from_raw(&self, raw: *mut crate::FileHandle) -> Option<crate::FileRef> {
        if raw.is_null() { return None; }
        // SAFETY: slot removal transfers its published Arc to this writer.
        Some(unsafe { Arc::from_raw(raw) })
    }

    pub(super) fn retire(&self, published: crate::FileRef) -> crate::FileRef {
        let caller = Arc::clone(&published);
        sync::call_rcu(alloc::boxed::Box::new(move || drop(published)));
        caller
    }

    pub(super) fn clone_slot_locked(&self, fd: usize) -> Option<crate::FileRef> {
        let raw = self.slots.get(fd)?.load(Ordering::Acquire);
        if raw.is_null() { return None; }
        // SAFETY: caller holds the writer lock, so the published Arc cannot retire.
        unsafe { Arc::increment_strong_count(raw); Some(Arc::from_raw(raw)) }
    }
}

impl Default for FdTable {
    fn default() -> Self { Self::new() }
}

impl Drop for FdTable {
    fn drop(&mut self) {
        let mut files = Vec::new();
        for slot in self.slots.iter_mut() {
            let raw = *slot.get_mut();
            if raw.is_null() { continue; }
            // SAFETY: exclusive final drop consumes each published slot Arc once.
            files.push(unsafe { Arc::from_raw(raw) });
        }
        // Linux `put_files_struct` → `close_files` → `filp_close(file, files)`
        // for every open descriptor. The POSIX record locks this table owns die
        // with it, so a process exiting while holding an `fcntl(F_SETLK)` byte
        // range must release it here — otherwise a peer parked in
        // `fcntl(F_SETLKW)` waits on a holder that no longer exists, forever.
        let owner = super::close::files_owner(self);
        for file in files {
            let _ = super::close::filp_close(owner, file);
        }
    }
}
