use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use vfs::mapping::AddressSpaceOps;
use vfs::{InodeRef, KResult};
use crate::rootfs::inode::data::Ext4FileData;

/// ext4 file `address_space` (`i_mapping`) routes every data operation through
/// the one inode-owned frame store. # C: O(1)
pub(crate) struct Ext4FileMapping { pub(crate) data: Arc<Ext4FileData> }

impl AddressSpaceOps for Ext4FileMapping {
    fn shared_frame(&self, off: u64) -> KResult<Option<vfs::SharedFrame>> {
        // SAFETY: mmap fault handling runs in process context and holds no
        // spinlock while acquiring the sleeping invalidate semaphore.
        let _invalidate = unsafe { self.data.frames.invalidate_lock.read() };
        self.data.frames.shared_frame(off)
    }

    fn fault_around_frame(&self, off: u64) -> KResult<Option<vfs::SharedFrame>> {
        // SAFETY: fault-around runs in process context and holds no spinlock;
        // this acquire may sleep behind an extent invalidation.
        let _invalidate = unsafe { self.data.frames.invalidate_lock.read() };
        self.data.frames.fault_around_frame(off)
    }

    fn page_mkwrite(&self, inode: &InodeRef, off: u64) -> KResult<()> {
        // Linux dirties a medium-backed page in page_mkwrite, not in the
        // read-side shared-frame lookup. This is the sole owner for a
        // buffered MAP_SHARED write fault.
        while self.data.st.mount.delayed_window() == 0 {
            let page = off / hal::PAGE_SIZE_BYTES * hal::PAGE_SIZE_BYTES;
            let len = self.size().saturating_sub(page).min(hal::PAGE_SIZE_BYTES) as usize;
            if len == 0 { return Err(vfs::VfsError::Eio); }
            let (admitted, handle, mapping, activation) = self.data.frames.lock_write_window(page, len)
                .map_err(|e| super::sync_file::fs_err(&self.data.st, e))?;
            let valid = self.size().saturating_sub(page).min(hal::PAGE_SIZE_BYTES) as usize;
            if valid > len {
                drop(mapping);
                drop(handle);
                drop(activation);
                continue;
            }
            if admitted < valid { return Err(vfs::VfsError::Enospc); }
            let result = self.data.frames.page_mkwrite(inode, off, Some(&activation));
            drop(mapping);
            let published = handle.finish(Ok(())).map_err(|e| super::sync_file::fs_err(&self.data.st, e));
            return result.and(published);
        }
        // SAFETY: delayed faults only reserve space while retaining their inode mapping.
        let _invalidate = unsafe { self.data.frames.invalidate_lock.read() };
        self.data.frames.page_mkwrite(inode, off, None)
    }

    fn read_at(&self, off: u64, dst: &mut [u8]) -> KResult<usize> {
        // SAFETY: buffered file reads run in process context and hold no
        // spinlock while acquiring the sleeping invalidate semaphore.
        let _invalidate = unsafe { self.data.frames.invalidate_lock.read() };
        self.data.frames.read_framed(off, dst)
    }

    fn writeback(&self) -> Result<(), ()> { self.data.frames.writeback() }

    fn has_dirty_pages(&self) -> bool { self.data.frames.has_dirty_pages() }

    fn writeback_range(&self, start: u64, end: u64) -> Result<(), ()> {
        self.data.frames.writeback_range(start, end)
    }

    /// Backend half of an `fsync` reached without an open description
    /// (`msync(MS_SYNC)`): the SAME journal commit + device barrier
    /// `ext4_sync_file` performs for `f_op->fsync`, so the two routes to
    /// durability cannot diverge. # C: O(journal tx)
    fn sync_backing(&self) -> Result<(), ()> {
        self.data.st.mount.commit_batch_for(Some((self.data.ino, true)), false)
            .map(|_| ()).map_err(|_| ())
    }

    fn mincore_page(&self, off: u64) -> bool { self.data.frames.mincore_page(off) }

    fn cachestat(&self, range: vfs::CachestatRange) -> vfs::CachestatCounts {
        self.data.frames.cachestat(range)
    }

    /// One coalesced device read per window instead of the generic
    /// page-at-a-time loop: a contiguous file maps to one physical run, so the
    /// caller's whole readahead window is a single block request.
    fn readahead(&self, start: u64, nr_pages: u64) {
        self.data.frames.readahead(start, nr_pages);
    }

    fn invalidate_range(&self, start: u64, end: u64) -> usize {
        // SAFETY: truncate invalidation runs in process context and holds no
        // spinlock while taking the sleeping exclusive semaphore.
        let _invalidate = self.data.frames.lock_writeback_idle(start, end);
        self.data.frames.invalidate_range(start, end)
    }

    fn try_invalidate_pages(&self, start_idx: u64, end_idx: u64) -> usize {
        self.data.frames.try_invalidate_pages(start_idx, end_idx)
    }

    fn reserved_bytes(&self) -> u64 { self.data.frames.delayed.reserved_bytes(&self.data.st.mount) }

    fn size(&self) -> u64 { self.data.size_hint.load(Ordering::Acquire) }
}
