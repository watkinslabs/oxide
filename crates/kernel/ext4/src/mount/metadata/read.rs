use alloc::vec::Vec;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use crate::mount::{MetadataRead, Mount, MountError};
use crate::mount::io::read_byte_range;
use super::cache::publish_metadata;

impl Mount {
    /// Read one fs-block from the transaction shadow, then the clean metadata
    /// buffer cache, then the underlying device.  This is the ext4 equivalent
    /// of Linux's buffer-cache lookup before `sb_bread` submits I/O.
    /// # C: O(log N) cache lookup or O(1) device I/O on a cold block
    #[inline(never)]
    pub(crate) fn read_metadata_block_shared(&self, lba: u64)
        -> Result<alloc::sync::Arc<Vec<u8>>, MountError>
    {
        // An invalidation can race the completion of the device read. Retry
        // from the top until one generation is observed consistently; this is
        // a state transition loop, not recursive re-entry that can grow the
        // call stack under sustained journal traffic.
        loop {
        let bs = self.sb.block_size as u64;
        let (cached, owner, created, epoch) = {
            let mut s = self.state.lock();
            if let Some(buf) = s.shadow.as_ref().and_then(|m| m.get(&lba).cloned()) {
                if buf.len() == bs as usize { return Ok(alloc::sync::Arc::new(buf)); }
                // A journal shadow is an in-flight full filesystem block. A
                // short value cannot be interpreted as metadata: Linux's
                // buffer-head/page-cache contract never publishes a partial
                // block as a readable buffer.
                return Err(MountError::Inode(crate::InodeError::BadLen));
            }
            let cached = match s.metadata_cache.get(&lba).cloned() {
                Some(buf) if buf.len() == bs as usize => Some(buf),
                Some(_) => {
                    // Clean cache entries are replaceable. Drop a malformed
                    // entry and perform the authoritative device read below;
                    // retaining it would turn one bad cache publication into
                    // a repeatable SIGBUS on every file fault for this block.
                    s.metadata_cache.remove(&lba);
                    None
                }
                None => None,
            };
            if cached.is_some() { (cached, None, false, s.metadata_epoch) }
            else {
                let (read, created) = s.metadata_buffers.entry(lba).or_default().start_read();
                (None, Some(read), created, s.metadata_epoch)
            }
        };
        if let Some(buf) = cached { return Ok(buf); }

        // If another reader owns this LBA, wait for its single completion.
        // Only the creator recorded by `created` performs the device read.
        if !created {
            let (read_epoch, result) = wait_metadata_read(owner.unwrap());
            if read_epoch == epoch { return result; }
            continue;
        }
        let result = match read_byte_range(&*self.dev, lba * bs, self.sb.block_size as usize) {
            Err(error) => Err(error),
            Ok(buf) if buf.len() != bs as usize =>
                Err(MountError::Inode(crate::InodeError::BadLen)),
            Ok(buf) => {
                let buf = Arc::new(buf);
                let mut s = self.state.lock();
                if s.metadata_epoch == epoch { publish_metadata(&mut s, lba, Arc::clone(&buf)); }
                Ok(buf)
            }
        };
        let read = owner.as_ref().unwrap();
        let returned = result.clone();
        // Publish the result before releasing the buffer's read ownership.
        // In particular, an error has no clean-cache entry for a later reader
        // to find: removing the map entry first opens a window in which that
        // reader starts a duplicate device request while the original owner
        // has not yet woken its waiters. Linux completes/unlocks the buffer
        // before the lookup can be retried, so the failed request remains the
        // source of truth for every waiter already admitted to it.
        read.complete(epoch, result);
        let mut state = self.state.lock();
        let buffer = state.metadata_buffers.get_mut(&lba).expect("in-flight metadata buffer");
        buffer.read = None;
        if state.metadata_epoch != epoch { continue; }
        break returned;
        }
    }

    /// Owned copy of one metadata block, for the callers that edit the bytes
    /// before writing them back. A reader that only inspects the block should
    /// take [`Mount::read_metadata_block_shared`] instead: this copies the
    /// whole filesystem block.
    /// # C: O(block size) on top of the shared read
    #[inline]
    pub(crate) fn read_metadata_block(&self, lba: u64) -> Result<Vec<u8>, MountError> {
        self.read_metadata_block_shared(lba).map(|buf| (*buf).clone())
    }
}

pub(super) fn wait_metadata_read(read: Arc<MetadataRead>) -> (u64, Result<Arc<Vec<u8>>, MountError>) {
    #[cfg(target_os = "oxide-kernel")]
    if sched::current().is_some() && !sched::preempt::in_atomic() {
        let _ = unsafe { sched::live::wait_event_uninterruptible(&read.wait, || {
            read.done.load(Ordering::Acquire)
        }) };
    } else {
        while !read.done.load(Ordering::Acquire) { core::hint::spin_loop(); }
    }
    #[cfg(not(target_os = "oxide-kernel"))]
    while !read.done.load(Ordering::Acquire) { core::hint::spin_loop(); }
    read.result.lock().as_ref().cloned().expect("metadata read completion publishes a result")
}
