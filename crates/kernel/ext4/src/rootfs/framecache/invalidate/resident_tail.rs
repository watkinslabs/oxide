//! A truncate retains the actual resident tail frame across mapping publication.
use super::super::{Ext4FrameStore, PG};
use vfs::{Inode, KResult, VfsError};

struct ResidentTail {
    pa: u64,
    base: *mut u8,
}

impl Drop for ResidentTail {
    fn drop(&mut self) {
        // SAFETY: preparation acquired exactly one object reference under pages ownership.
        unsafe { pmm::setup::dec_object_ref_and_maybe_free_frame(self.pa); }
    }
}

/// Operation-local lifetime only: bytes and cache membership remain canonical.
pub(crate) struct PreparedCacheTruncate<'a> {
    store: &'a Ext4FrameStore,
    size: u64,
    tail: Option<ResidentTail>,
}

impl Ext4FrameStore {
    /// Caller owns invalidate_lock exclusively until completion or cancellation.
    /// Pin only an existing tail: no page fill, byte change or dirty-tag change.
    /// # C: O(log resident pages)
    pub(crate) fn prepare_cache_truncate(&self, size: u64) -> KResult<PreparedCacheTruncate<'_>> {
        let pa = if size.is_multiple_of(PG as u64) { None } else {
            let pages = self.pages.lock();
            pages.get(&(size / PG as u64)).map(|page| {
                // SAFETY: the canonical pages entry retains its object until this pin is acquired.
                unsafe { pmm::setup::inc_object_ref(page.pa); }
                page.pa
            })
        };
        let tail = if let Some(pa) = pa {
            let mut tail = ResidentTail { pa, base: core::ptr::null_mut() };
            if !pmm::setup::lock_page(pa) { return Err(VfsError::Eio); }
            let base = pmm::setup::frame_ptr(pa);
            pmm::kassert!(pmm::setup::unlock_page(pa), "prepared tail page lock ownership");
            tail.base = base.ok_or(VfsError::Eio)?;
            Some(tail)
        } else { None };
        Ok(PreparedCacheTruncate { store: self, size, tail })
    }
}

impl PreparedCacheTruncate<'_> {
    /// Mapping publication succeeded. Retire bytes without I/O, allocation or quota lookup.
    /// # C: O(resident trailing pages + file mappings)
    pub(crate) fn complete(self, inode: &Inode) {
        let first = self.size.div_ceil(PG as u64);
        let rmap = inode.file_rmap();
        rmap.unmap_truncate_range(first, u64::MAX);
        self.store.invalidate_range(self.size, u64::MAX);
        if !self.size.is_multiple_of(PG as u64) {
            let page = self.size / PG as u64;
            let keep = self.store.dirty_mask(page * PG as u64, self.size);
            let mut dirty = self.store.dirty.lock();
            if let Some(bits) = dirty.get_mut(&page) {
                *bits &= keep;
                if *bits == 0 {
                    dirty.remove(&page);
                    vfs::memory_accounting::account_file_cache_discard_dirty(1);
                }
            }
        }
        rmap.unmap_truncate_range(first, u64::MAX);
        if let Some(tail) = self.tail.as_ref() {
            // A retained object pin keeps PMM metadata and its HHDM address valid.
            // No journal/allocator owner is held while waiting for this page lock.
            pmm::kassert!(pmm::setup::lock_page(tail.pa), "pinned resident truncate tail lifetime");
            let offset = (self.size % PG as u64) as usize;
            // SAFETY: preparation validated this PMM address; the object pin and page lock
            // remain held, and the write stays within the trailing bytes of that frame.
            unsafe { core::ptr::write_bytes(tail.base.add(offset), 0, PG - offset); }
            #[cfg(feature = "debug-fillverify")]
            {
                let page = self.size / PG as u64;
                if self.store.pages.lock().get(&page).is_some_and(|current| current.pa == tail.pa) {
                    if let Some(sum) = self.store.sums.lock().get_mut(&page) {
                        *sum = super::super::debug::page_sum(tail.base);
                    }
                }
            }
            pmm::kassert!(pmm::setup::unlock_page(tail.pa), "completed tail page lock ownership");
        }
    }
}
