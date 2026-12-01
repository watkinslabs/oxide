//! The mapped SQ flags word shared by wakeups, CQ overflow, and task work.
use super::uapi::IORING_SQ_TASKRUN;

pub(crate) struct SqFlags { word: usize, pending: usize }

impl SqFlags {
    /// # Safety
    /// The owner retains this aligned writable word until replacement or drop.
    /// All writers hold the same IRQ-safe lock. # C: O(1)
    pub(crate) unsafe fn new(word: usize) -> Self { Self { word, pending: 0 } }

    /// Change only the caller's bits in the mapped word. # C: O(1)
    pub(crate) fn update(&mut self, update: impl FnOnce(u32) -> u32) {
        let ptr = self.word as *mut u32;
        // SAFETY: the constructor/replacement retains the mapped word and
        // mutable access serializes every kernel write under the owner's lock.
        unsafe { ptr.write_volatile(update(ptr.read_volatile())); }
    }

    /// Publish presence of work across all submitters feeding this ring. # C: O(1)
    pub(crate) fn note_taskrun(&mut self, queued: bool) {
        if queued {
            self.pending += 1;
            if self.pending == 1 { self.update(|word| word | IORING_SQ_TASKRUN); }
        } else {
            self.pending -= 1;
            if self.pending == 0 { self.update(|word| word & !IORING_SQ_TASKRUN); }
        }
    }

    /// # Safety
    /// Both words meet the constructor contract and remain live during the
    /// transfer. The new word replaces the old one under the same lock. # C: O(1)
    pub(crate) unsafe fn replace(&mut self, new: usize) {
        // SAFETY: the old word is still valid under the owner's lock.
        let old = unsafe { (self.word as *const u32).read_volatile() };
        self.word = new;
        self.update(|_| old);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io_uring_abi::uapi::{IORING_SQ_CQ_OVERFLOW, IORING_SQ_NEED_WAKEUP};

    #[test]
    fn resize_preserves_pending_taskrun_and_routes_later_updates_to_new_header() {
        let mut original = IORING_SQ_NEED_WAKEUP;
        let mut replacement = 0u32;
        // SAFETY: both aligned locals are live through every access; this
        // test owns initialization, publication, replacement and retirement.
        let mut flags = unsafe { SqFlags::new(&raw mut original as usize) };
        flags.note_taskrun(true);
        flags.note_taskrun(true);
        flags.update(|word| word | IORING_SQ_CQ_OVERFLOW);
        // SAFETY: replacement remains live for the rest of this owner.
        unsafe { flags.replace(&raw mut replacement as usize); }
        assert_eq!(replacement, IORING_SQ_NEED_WAKEUP | IORING_SQ_CQ_OVERFLOW | IORING_SQ_TASKRUN);
        flags.note_taskrun(false);
        assert_eq!(original, replacement);
        flags.update(|word| word & !IORING_SQ_NEED_WAKEUP);
        flags.note_taskrun(false);
        assert_eq!(replacement, IORING_SQ_CQ_OVERFLOW);
        assert_ne!(original & IORING_SQ_TASKRUN, 0);
    }
}
