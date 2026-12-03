//! File/shmem reverse-map ownership (`address_space->i_mmap`).
//!
//! `FileRmap` belongs to one canonical file backing, not to a physical page.
//! Each file VMA contributes one interval edge.  A resident page stores this
//! owner plus its file-page index in PageMeta; reclaim then walks only the
//! mappings of that inode and PTE-verifies candidates before mutation.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use sync::{AnonVma as FileRmapClass, Spinlock};

use crate::{address_space::AddressSpace, Error, KResult};

/// Machine-owned teardown half installed by PMM at user-address-space init.
/// FileRmap remains the one interval owner; PMM only mutates verified leaves.
pub type TruncateUnmapHook = fn(&FileRmap, u64, u64) -> usize;

static TRUNCATE_UNMAP: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Install the PMM leaf-teardown half. # C: O(1)
pub fn set_truncate_unmap_hook(hook: TruncateUnmapHook) {
    TRUNCATE_UNMAP.store(hook as *mut (), Ordering::Release);
}

/// Whether boot installed the machine half. # C: O(1)
pub fn truncate_unmap_hook_installed() -> bool {
    !TRUNCATE_UNMAP.load(Ordering::Acquire).is_null()
}

/// One `address_space->i_mmap` interval. `file_page_start` is the backing
/// page index corresponding to `start`; it makes split VMAs and nonzero file
/// offsets exact without deriving ownership from a virtual address.
pub struct FileRmapTarget {
    seq:             u64,
    mm:              Weak<AddressSpace>,
    start:           u64,
    end:             u64,
    file_page_start: u64,
    may_write:       bool,
}

struct FileRmapState {
    next_seq: u64,
    targets: Vec<FileRmapTarget>,
    pending_writable: usize,
    writable_denied: bool,
    cache_owner: Option<Weak<dyn FileCacheOwner>>,
    resident_cache_owner: Option<Arc<dyn FileCacheOwner>>,
}

/// Canonical file-page cache reached from a resident page's mapping owner.
/// Reclaim holds the page lock and an independent owner reference while this
/// callback removes the exact clean, unmapped cache entry. # C: O(log N_pages)
pub trait FileCacheOwner: Send + Sync {
    fn reclaim_clean_page(&self, pa: u64, index: u64) -> bool;
}

/// Linux-shaped file reverse-map owner plus `i_mmap_writable` state. PageMeta
/// holds a strong reference while a resident shared page names this mapping.
/// Weak mms avoid pinning a dead process through an inode.
pub struct FileRmap {
    state: Spinlock<FileRmapState, FileRmapClass>,
    invalidation: AtomicU64,
}

/// A writable shared mmap admitted before VMA placement. Its lifetime covers
/// address selection and destructive `MAP_FIXED` teardown, closing the race
/// with `F_SEAL_WRITE`. # C: O(1)
pub struct WritableMapReservation {
    owner: Arc<FileRmap>,
}

impl Drop for WritableMapReservation {
    fn drop(&mut self) {
        let mut state = self.owner.state.lock();
        debug_assert!(state.pending_writable != 0);
        state.pending_writable -= 1;
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum WriteSealError {
    Busy,
}

/// Frame selection may sleep. Revalidate this snapshot under the destination
/// page-table lock so invalidation either wins or tears down the new PTE.
pub(crate) struct FileFaultSnapshot<'a>(Option<(&'a FileRmap, u64)>);

impl<'a> FileFaultSnapshot<'a> {
    pub(crate) fn new(owner: Option<&'a FileRmap>) -> Self {
        Self(owner.map(|owner| {
            let sequence = owner.invalidation.load(Ordering::Acquire);
            (owner, sequence)
        }))
    }

    pub(crate) fn current(&self) -> bool {
        self.0.as_ref().is_none_or(|(owner, seq)| owner.invalidation.load(Ordering::Acquire) == *seq)
    }
}

impl FileRmap {
    /// # C: O(1)
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            invalidation: AtomicU64::new(0),
            state: Spinlock::new(FileRmapState {
                next_seq: 1,
                targets: Vec::new(),
                pending_writable: 0,
                writable_denied: false,
                cache_owner: None,
                resident_cache_owner: None,
            }),
        })
    }

    /// Bind the one page-cache implementation belonging to this mapping.
    /// The weak edge avoids mapping → cache → mapping lifetime cycles. # C: O(1)
    pub fn bind_cache_owner(&self, owner: Weak<dyn FileCacheOwner>) {
        let mut state = self.state.lock();
        assert!(state.cache_owner.is_none(), "file cache owner already bound");
        state.cache_owner = Some(owner);
    }

    /// Pin the cache while at least one resident page names this mapping.
    /// # C: O(1)
    pub fn retain_resident_cache(&self) -> bool {
        let mut state = self.state.lock();
        if state.resident_cache_owner.is_some() { return true; }
        state.resident_cache_owner = state.cache_owner.as_ref().and_then(Weak::upgrade);
        state.resident_cache_owner.is_some()
    }

    /// Drop the resident-page lifetime pin after the cache becomes empty.
    /// # C: O(1)
    pub fn release_resident_cache(&self) { self.state.lock().resident_cache_owner = None; }

    /// Dispatch reclaim to the exact page-cache owner named by PageMeta.
    /// # C: O(1) dispatch + owner callback
    pub fn reclaim_clean_page(&self, pa: u64, index: u64) -> bool {
        let owner = self.state.lock().resident_cache_owner.clone();
        owner.is_some_and(|owner| owner.reclaim_clean_page(pa, index))
    }

    /// Linux `mapping_map_writable`: reserve a future `VM_SHARED|VM_MAYWRITE`
    /// VMA unless `mapping_deny_writable` already won. # C: O(1)
    pub fn reserve_writable(self: &Arc<Self>) -> KResult<WritableMapReservation> {
        let mut state = self.state.lock();
        if state.writable_denied { return Err(Error::Perm); }
        state.pending_writable = state.pending_writable.checked_add(1).ok_or(Error::NoMem)?;
        Ok(WritableMapReservation { owner: Arc::clone(self) })
    }

    /// Link one live MAP_SHARED file VMA. # C: amortised O(1)
    #[cfg(test)]
    fn attach(
        &self,
        mm: Weak<AddressSpace>,
        start: u64,
        end: u64,
        file_page_start: u64,
        may_write: bool,
    ) {
        self.replace(&mm, &[start], &[crate::tree::Span { start, end, first: file_page_start, may_write }]);
    }

    /// Replace all changed ranges for this mapping without exposing a hole to
    /// truncate or the writable seal check. # C: O(N log K + K)
    pub(crate) fn replace(&self, mm: &Weak<AddressSpace>, old: &[u64], new: &[crate::tree::Span]) {
        let mut state = self.state.lock();
        if !old.is_empty() {
            state.targets.retain(|t| !t.mm.ptr_eq(mm) || old.binary_search(&t.start).is_err());
        }
        for s in new {
            let seq = state.next_seq;
            state.next_seq = seq.checked_add(1).expect("file rmap sequence exhausted");
            state.targets.push(FileRmapTarget {
                seq,
                mm: mm.clone(), start: s.start, end: s.end, file_page_start: s.first, may_write: s.may_write,
            });
        }
    }

    /// Unlink every edge covered by one current VMA interval. Adjacent mmap
    /// insertions can merge in the VMA tree while retaining one rmap edge per
    /// insertion; removing the merged VMA must retire all of them.
    /// # C: O(N_vmas_for_file)
    pub fn detach(&self, mm: &Weak<AddressSpace>, start: u64, end: u64, _file_page_start: u64) {
        let mm_ptr = mm.as_ptr();
        let mut state = self.state.lock();
        state.targets.retain(|target| {
            target.mm.as_ptr() != mm_ptr || target.start < start || target.end > end
        });
    }

    /// Linux `mapping_deny_writable` plus seal publication. The mapping state
    /// remains locked across `publish`, so either a writable-map reservation
    /// wins and sealing reports EBUSY, or the seal wins and later reservations
    /// report EPERM. A failed CAS rolls the denial back. # C: O(N_vmas_for_file)
    pub fn commit_write_seal<F: FnOnce() -> bool>(
        &self,
        publish: F,
    ) -> Result<bool, WriteSealError> {
        let mut state = self.state.lock();
        state.targets.retain(|target| target.mm.strong_count() != 0);
        let was_denied = state.writable_denied;
        if !was_denied {
            if state.pending_writable != 0
                || state.targets.iter().any(|target| target.may_write)
            {
                return Err(WriteSealError::Busy);
            }
            state.writable_denied = true;
        }
        let published = publish();
        if !published && !was_denied { state.writable_denied = false; }
        Ok(published)
    }

    /// Yield all live mappings for one file page.  The result is a candidate
    /// set only: caller must hold the target PTE lock and verify both the PA
    /// and VMA before replacing the leaf. # C: O(N_vmas_for_file)
    pub fn walk_page<F: FnMut(Arc<AddressSpace>, u64)>(&self, page_index: u64, mut f: F) -> KResult<()> {
        self.walk_range(page_index, page_index.saturating_add(1), |mm, va, _, pages| {
            debug_assert_eq!(pages, 1);
            f(mm, va);
        })
    }

    /// Change verified shared-file PTEs during writeback. The interval sequence
    /// identifies the exact published mapping, including its backing offset.
    /// A replacement at the same VA gets a new sequence. The PTE operation
    /// must be nonblocking and verify the expected frame. Shootdowns run after
    /// releasing both locks. # C: O(N_vmas + visits log N_vmas)
    pub fn clean_shared_page(
        &self, index: u64, mut protect: impl FnMut(&AddressSpace, u64) -> bool,
        mut flush: impl FnMut(&AddressSpace, u64),
    ) {
        self.visit_range(index, index.saturating_add(1), |seq, mm, va, _, _| {
            if self.with_writable_pte(seq, &mm, || protect(&mm, va)) {
                flush(&mm, va);
            }
        });
    }

    fn with_writable_pte(&self, seq: u64, mm: &AddressSpace, protect: impl FnOnce() -> bool) -> bool {
        let _pt = mm.lock_page_table();
        let state = self.state.lock();
        let Ok(i) = state.targets.binary_search_by_key(&seq, |t| t.seq) else { return false; };
        // This bit belongs only to shared mappings admitted with MAYWRITE.
        // Private COW aliases and permanently read-only leaves need no rearm.
        state.targets[i].may_write && protect()
    }

    /// Yield the live VMA spans intersecting file-page range `[first, end)`.
    /// An increasing publication cursor makes this allocation-free: truncate cannot
    /// abandon PTE revocation because heap allocation failed. The callback
    /// runs after the interval lock is dropped. # C: O(N_vmas + visits log N_vmas)
    pub fn walk_range<F: FnMut(Arc<AddressSpace>, u64, u64, u64)>(
        &self, first: u64, end: u64, mut f: F,
    ) -> KResult<()> {
        self.visit_range(first, end, |_, mm, va, page, pages| f(mm, va, page, pages));
        Ok(())
    }

    fn visit_range(&self, first: u64, end: u64, mut f: impl FnMut(u64, Arc<AddressSpace>, u64, u64, u64)) {
        if end <= first { return; }
        let mut after = 0;
        loop {
            let visit = {
                let state = self.state.lock();
                let at = state.targets.partition_point(|t| t.seq <= after);
                state.targets[at..].iter().find_map(|t| {
                    let pages = (t.end - t.start) / hal::PAGE_SIZE_BYTES;
                    let lo = first.max(t.file_page_start);
                    let hi = end.min(t.file_page_start.saturating_add(pages));
                    if hi <= lo { return None; }
                    let va = t.start + (lo - t.file_page_start) * hal::PAGE_SIZE_BYTES;
                    Some((t.seq, t.mm.upgrade()?, va, lo, hi - lo))
                })
            };
            let Some((seq, mm, va, page, pages)) = visit else { break; };
            after = seq;
            // Never call into an mm while the i_mmap interval lock is held: a
            // concurrent munmap/mprotect detaches under its VMA lock and must
            // not invert that order against pageout's PTE/VMA revalidation.
            f(seq, mm, va, page, pages);
        }
    }

    /// Invalidate speculative PTE installs before removing or write-protecting
    /// existing file leaves under each destination PTE lock. # C: O(1)
    pub fn invalidate_fault_frames(&self) {
        self.invalidation.fetch_add(1, Ordering::AcqRel);
    }

    /// Remove every private and shared PTE covering `[first, end)` before a
    /// truncate drops those file pages. PMM supplies TLB/refcount effects.
    /// # C: O(N_vmas + mapped pages)
    pub fn unmap_truncate_range(&self, first: u64, end: u64) -> usize {
        // In-flight faults must discard frames selected before the PTE walk.
        // The walk takes the same page-table lock as each final install.
        self.invalidate_fault_frames();
        let raw = TRUNCATE_UNMAP.load(Ordering::Acquire);
        if raw.is_null() { return 0; }
        // SAFETY: the slot is written only by `set_truncate_unmap_hook` from
        // this exact function type; Release/Acquire publishes a static address.
        let unmap: TruncateUnmapHook = unsafe {
            core::mem::transmute::<*mut (), TruncateUnmapHook>(raw)
        };
        unmap(self, first, end)
    }

    /// # C: O(N_vmas_for_file)
    pub fn live_target_count(&self) -> usize {
        self.state.lock().targets.iter()
            .filter(|target| target.mm.strong_count() != 0).count()
    }
}

#[cfg(test)]
mod tests;
