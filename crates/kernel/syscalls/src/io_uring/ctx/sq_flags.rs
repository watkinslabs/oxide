//! The geometry lock nests outside the SQ flags lock. IRQ publication
//! takes only the flags lock; a resize retains both regions through transfer.
use crate::io_uring::{iowq::jobs::Irq, ring::IoUring};
use crate::io_uring_abi::{layout::RING_SQ_FLAGS, uapi::IORING_SETUP_TASKRUN_FLAG};
pub(super) use crate::io_uring_abi::submit_flags::SqFlags;

pub(super) fn new(ring: &IoUring) -> SqFlags {
    // SAFETY: the inode retains this region until replace_sq_flags transfers
    // its header to the new region; all flag accesses take the same lock.
    unsafe { SqFlags::new(ring.rings.at(RING_SQ_FLAGS as u64) as usize) }
}

impl super::IoUringInode {
    /// Publish a mapped flags update. # C: O(1)
    pub(in crate::io_uring) fn update_sq_flags(&self, update: impl FnOnce(u32) -> u32) {
        self.sq_flags.lock_irqsave::<Irq>().update(update);
    }

    /// Track work awaiting its submitter across all queues feeding this ring.
    /// # C: O(1)
    pub(in crate::io_uring) fn note_taskrun(&self, queued: bool) {
        if self.flags & IORING_SETUP_TASKRUN_FLAG == 0 { return; }
        self.sq_flags.lock_irqsave::<Irq>().note_taskrun(queued);
    }

    /// Transfer flags while the geometry lock retains both regions. # C: O(1)
    pub(in crate::io_uring) fn replace_sq_flags(&self, ring: &IoUring) {
        let new = ring.rings.at(RING_SQ_FLAGS as u64) as usize;
        // SAFETY: the caller owns both regions under the geometry lock, and
        // this lock prevents IRQ writers from retaining the old header.
        unsafe { self.sq_flags.lock_irqsave::<Irq>().replace(new); }
    }
}
