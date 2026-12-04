//! Direct-I/O and swap-mutation lifetime tokens for one regular inode.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use vfs::Inode;

use super::Ext4FileData;

/// A synchronous mutation admitted before swap activation. # C: O(1)
pub(crate) struct SwapMutation<'a> { file: &'a Ext4FileData }

/// An asynchronous mutation retained through device and filesystem completion. # C: O(1)
pub(crate) struct AsyncSwapMutation { file: Arc<Ext4FileData> }

/// Lifetime token for one direct transfer. Async ext4 I/O keeps this token in
/// its completion owner; synchronous I/O drops it on return. # C: O(1)
pub(crate) struct DioToken { file: Arc<Ext4FileData> }

impl Drop for DioToken {
    fn drop(&mut self) {
        if self.file.dio_count.fetch_sub(1, Ordering::AcqRel) == 1 { self.file.dio_wait.wake_all(); }
    }
}

impl Drop for SwapMutation<'_> {
    fn drop(&mut self) { self.file.finish_swap_mutation(); }
}

impl Drop for AsyncSwapMutation {
    fn drop(&mut self) { self.file.finish_swap_mutation(); }
}

impl Ext4FileData {
    /// Begin one direct transfer before its extent snapshot is taken. # C: O(1)
    pub(crate) fn begin_dio(self: &Arc<Self>) -> DioToken {
        self.dio_count.fetch_add(1, Ordering::AcqRel);
        DioToken { file: self.clone() }
    }

    /// Wait until all direct transfers have released their extent snapshots. # C: O(waiters)
    pub(crate) fn wait_dio(&self) {
        // SAFETY: process context holds no lock needed by DioToken::drop.
        let _ = unsafe { sched::live::wait_event_uninterruptible(&self.dio_wait,
            || self.dio_count.load(Ordering::Acquire) == 0) };
    }

    /// Close admission while outstanding extent snapshots drain. # C: O(waiters)
    pub(crate) fn exclude_dio(&self) -> sched::rwsem::RwSemWriteGuard<'_, ()> {
        // SAFETY: process context enters before locks needed by completion.
        let admission = unsafe { self.dio_admission.write() };
        self.wait_dio();
        admission
    }

    fn finish_swap_mutation(&self) {
        if self.swap_mutations.fetch_sub(1, Ordering::AcqRel) == 1 { self.swap_wait.wake_all(); }
    }

    fn admit_swap_mutation(&self, inode: &Inode) -> Result<(), vfs::VfsError> {
        self.swap_mutations.fetch_add(1, Ordering::AcqRel);
        if !inode.is_swapfile() { return Ok(()); }
        self.finish_swap_mutation();
        Err(vfs::VfsError::Etxtbsy)
    }

    /// Admit one synchronous mutation unless the inode is active swap. # C: O(1)
    pub(crate) fn begin_swap_mutation(&self, inode: &Inode) -> Result<SwapMutation<'_>, vfs::VfsError> {
        self.admit_swap_mutation(inode)?;
        Ok(SwapMutation { file: self })
    }

    /// Admit one queued mutation whose token survives submission return. # C: O(1)
    pub(crate) fn begin_async_swap_mutation(self: &Arc<Self>, inode: &Inode)
        -> Result<AsyncSwapMutation, vfs::VfsError>
    {
        self.admit_swap_mutation(inode)?;
        Ok(AsyncSwapMutation { file: self.clone() })
    }

    /// Publish swap ownership, then drain every earlier mutation. # C: O(waiters)
    pub(crate) fn begin_swap_activation(&self, inode: &Inode) -> Result<(), vfs::VfsError> {
        inode.claim_swapfile()?;
        // SAFETY: the inode claim closes admission and the predicate holds no mutation lock.
        let _ = unsafe { sched::live::wait_event_uninterruptible(&self.swap_wait,
            || self.swap_mutations.load(Ordering::Acquire) == 0) };
        Ok(())
    }
}
