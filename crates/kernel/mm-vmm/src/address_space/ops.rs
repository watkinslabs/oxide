use alloc::sync::Arc;
use alloc::vec::Vec;

use hal::UserVirtAddr;
use crate::tree::VmaTree;
use crate::vma::{Vma, VmaBacking, VmaFlags};
use crate::{Error, KResult};

use super::layout::{end_of_raw, validate_aligned, validate_len};
use super::limits::STACK_GROW_MAX;
use super::AddressSpace;

mod mprotect;
mod nt_region;
mod nt_placeholder;
pub(crate) use nt_placeholder::free_placeholder_exact;
mod zap;
pub use mprotect::{install_mprotect_backend, MprotectBackend, MprotectGrow, MprotectStep};
pub use zap::{install_unmap_leaves_hook, UnmapLeavesHook};
pub(crate) use zap::{complete_unmap_notices, UnmapNotices};
pub use nt_region::NtRegion;

impl AddressSpace {
    /// Link the first private page to its VMA family under this mm's mmap write guard.
    pub(crate) fn ensure_anon_owner(&self, live: &mut Vma) -> Arc<crate::AnonVma> {
        if let Some(owner) = live.anon_vma.as_ref() { return Arc::clone(owner); }
        let owner = crate::AnonVma::new();
        owner.attach_at(self.self_weak.clone(), live.start.as_u64(), live.end.as_u64(),
            live.anon_page_index(live.start).expect("nonempty mapped interval"));
        live.anon_vma = Some(Arc::clone(&owner));
        owner
    }

    /// Execute a short PTE operation against the current stable mapping.
    /// The callback cannot block or acquire the mapping semaphore. # C: O(log N + callback)
    pub fn with_mapping_pte<T>(&self, va: UserVirtAddr, op: impl FnOnce(&Vma) -> T) -> Option<T> {
        let layout = self.vmas.read();
        let vma = layout.find_containing(va)?;
        let _pt = self.lock_page_table();
        Some(op(vma))
    }

    /// Hold the live user page tables for a non-sleeping diagnostic or swap walk.
    pub fn with_live_page_table<T>(&self, walk: impl FnOnce() -> T) -> Option<T> {
        let layout = self.vmas.read();
        if layout.is_empty() { return None; }
        let _pt = self.lock_page_table();
        Some(walk())
    }

    /// Account a present leaf removed under its mapping and PTE guards.
    pub fn account_pte_remove(&self, vma: &Vma) { self.accounting.remove_pte(vma); }

    /// Nonblocking mapping guard for an rmap lookup from allocator context. # C: O(1)
    pub fn try_read_reclaim_vmas(&self) -> Option<impl core::ops::Deref<Target = VmaTree> + '_> {
        self.vmas.try_read()
    }

    /// Stabilize mappings and exclude concurrent faults for one short reclaim window. # C: O(1)
    pub fn try_write_reclaim_vmas(&self) -> Option<impl core::ops::Deref<Target = VmaTree> + '_> {
        self.vmas.try_write()
    }

    /// Reclaim must skip a table already held by the allocating task. # C: O(1)
    pub fn try_reclaim_pt(&self) -> Option<impl Drop + '_> { self.pt_lock.try_lock() }

    /// Charge a present-to-swap transition under its caller's mapping and PTE guards.
    /// # C: O(1)
    pub fn account_present_to_swap(&self, vma: &Vma) {
        self.accounting.remove_pte(vma);
        self.accounting.install_swap_pte();
    }

    /// Configure Linux `mm->def_flags` locking inheritance for new mappings.
    /// # C: O(1)
    pub fn set_mlock_future(&self, enabled: bool, onfault: bool) {
        use core::sync::atomic::Ordering;
        self.mlock_onfault.store(enabled && onfault, Ordering::Release);
        self.mlock_future.store(enabled, Ordering::Release);
    }

    /// Whether a new VMA must be locked and whether it is on-fault only.
    /// # C: O(1)
    pub fn mlock_future_policy(&self) -> (bool, bool) {
        use core::sync::atomic::Ordering;
        let enabled = self.mlock_future.load(Ordering::Acquire);
        (enabled, enabled && self.mlock_onfault.load(Ordering::Acquire))
    }

    /// Snapshot facts owned directly by this address space.
    /// # C: O(1)
    pub fn accounting_snapshot(&self) -> super::VmAccountingSnapshot { self.accounting.snapshot() }

    /// Book `n` pages this mm pins for a kernel object it shares refcounted RAM
    /// with. Paired with [`AddressSpace::release_pinned`] at the last unmap of
    /// that object; an unpaired charge walks this mm's `RLIMIT_MEMLOCK`
    /// headroom to zero and refuses every later such mapping. # C: O(1)
    pub fn charge_pinned(&self, n: u64) { self.accounting.charge_pinned(n); }

    /// Give `n` pinned pages back. # C: O(1)
    pub fn release_pinned(&self, n: u64) { self.accounting.release_pinned(n); }

    /// Pages this mm currently pins — the running total the admission ladder
    /// compares against `RLIMIT_MEMLOCK`. # C: O(1)
    pub fn pinned_pages(&self) -> u64 { self.accounting.pinned_pages() }

    /// PMM invokes this before clearing a present leaf while the VMA still
    /// exists. Leaf mutation is PMM/HAL-owned; backing classification is VMM-owned.
    /// # C: O(log N)
    pub fn account_pte_remove_at(&self, va: UserVirtAddr) {
        if let Some(vma) = self.find_vma(va) { self.account_pte_remove(&vma); }
    }

    /// A leaf installed into a hole by an owner outside the fault path (the
    /// userfaultfd monitor's `UFFDIO_COPY`/`UFFDIO_ZEROPAGE` fill). Callers
    /// that REPLACE a present leaf must not use this: the displaced page was
    /// already counted. # C: O(log N)
    pub fn account_pte_install_at(&self, va: UserVirtAddr) {
        if let Some(vma) = self.find_vma(va) { self.accounting.install_pte(&vma); }
    }

    /// Account one checked present→swap leaf replacement. # C: O(log N)
    pub fn account_present_to_swap_at(&self, va: UserVirtAddr) {
        if let Some(vma) = self.find_vma(va) { self.account_present_to_swap(&vma); }
    }

    /// Account one checked swap→present leaf replacement. # C: O(log N)
    pub fn account_swap_to_present_at(&self, va: UserVirtAddr) {
        if let Some(vma) = self.find_vma(va) { self.account_swap_to_present(&vma); }
    }

    /// Account the exact swap leaf restored while the mapping and PTE guards are held.
    pub fn account_swap_to_present(&self, vma: &Vma) {
        self.accounting.remove_swap_pte();
        self.accounting.install_pte(vma);
    }

    /// Account removal of a non-present swap leaf. # C: O(1)
    pub fn account_swap_remove(&self) { self.accounting.remove_swap_pte(); }

    /// Number of VMAs currently mapped.
    /// # C: O(1)
    pub fn vma_count(&self) -> usize {
        self.vmas.read().len()
    }

    /// Whether a VMA contains or follows the address. # C: O(log N)
    pub fn has_vma_at_or_above(&self, va: UserVirtAddr) -> bool {
        self.vmas.read().iter().next_back().is_some_and(|last| va < last.end)
    }

    /// Find the VMA covering `va` and return a snapshot. The returned
    /// `Vma` is independent of the tree (so the caller doesn't pin the
    /// read lock).
    /// # C: O(log N)
    pub fn find_vma(&self, va: UserVirtAddr) -> Option<Vma> {
        let g = self.vmas.read();
        g.find_containing(va).cloned()
    }

    /// Mark one newly-created VMA as the origin of a Windows section view and
    /// record its protection words. Both are VMM-owned and copied by every
    /// later split. # C: O(log N)
    pub fn set_mapping_origin(&self, va: UserVirtAddr, nt: crate::vma::NtProtect) -> bool {
        self.vmas.write().find_containing_mut(va).map(|vma| {
            vma.mapping_origin = Some(va);
            vma.nt_protect = nt;
            true
        }).unwrap_or(false)
    }

    /// Remove every VMA fragment belonging to one Windows section view.
    /// # C: O(K + log N)
    pub fn unmap_mapping_origin(&self, origin: UserVirtAddr) -> KResult<()> {
        let (start, len) = self.mapping_origin_extent(origin)?;
        self.munmap(start, len)
    }

    /// The contiguous extent every VMA sharing `origin` covers, refused when
    /// the members do not tile it exactly. Callers that also own page tables
    /// unmap the extent through their owner. # C: O(N)
    pub fn mapping_origin_extent(&self, origin: UserVirtAddr) -> KResult<(UserVirtAddr, usize)> {
        let vmas = self.snapshot_vmas();
        let members: Vec<&Vma> = vmas.iter().filter(|vma| vma.mapping_origin == Some(origin)).collect();
        if members.is_empty() { return Err(Error::Inval); }
        let start = members.iter().map(|vma| vma.start.as_u64()).min().ok_or(Error::Inval)?;
        let end = members.iter().map(|vma| vma.end.as_u64()).max().ok_or(Error::Inval)?;
        let mut cursor = start;
        for vma in vmas.iter().filter(|vma| vma.end.as_u64() > start && vma.start.as_u64() < end) {
            if vma.start.as_u64() != cursor || vma.mapping_origin != Some(origin) { return Err(Error::Inval); }
            cursor = vma.end.as_u64();
        }
        if cursor != end { return Err(Error::Inval); }
        Ok((UserVirtAddr::new(start).ok_or(Error::Inval)?, (end - start) as usize))
    }

    /// Flush dirty file-backed pages overlapping one fully mapped range and
    /// return the page-aligned range actually processed. Anonymous mappings
    /// are valid and require no backing-store operation. # C: O(N_vma + dirty pages)
    pub fn flush_virtual_range(&self, address: u64, size: u64) -> KResult<(u64, u64)> {
        let page = hal::PAGE_SIZE_BYTES as u64;
        let start = address & !(page - 1);
        let requested_end = if size == 0 { None } else { Some(address.checked_add(size).ok_or(Error::Inval)?) };
        let end = match requested_end {
            Some(raw) => raw.checked_add(page - 1).map(|value| value & !(page - 1)).ok_or(Error::Inval)?,
            None => {
                let va = UserVirtAddr::new(start).ok_or(Error::Inval)?;
                self.vmas.read().find_containing(va).map(|v| v.end.as_u64()).ok_or(Error::Inval)?
            }
        };
        if start >= end || UserVirtAddr::new(start).is_none() || UserVirtAddr::new(end - 1).is_none() { return Err(Error::Inval); }
        let tree = self.vmas.read();
        let mut cursor = start;
        for vma in tree.iter() {
            if vma.end.as_u64() <= cursor { continue; }
            if vma.start.as_u64() > cursor || vma.start.as_u64() >= end { return Err(Error::Inval); }
            let overlap_end = vma.end.as_u64().min(end);
            if let VmaBacking::File { backing, off } = &vma.backing {
                let file_start = off.checked_add(cursor - vma.start.as_u64()).ok_or(Error::Inval)?;
                let file_end = off.checked_add(overlap_end - vma.start.as_u64()).ok_or(Error::Inval)?;
                backing.fsync_range(file_start, file_end).map_err(|_| Error::Io)?;
            }
            cursor = overlap_end;
            if cursor >= end { return Ok((start, end - start)); }
        }
        Err(Error::Inval)
    }

    /// Tear a leaf only while `va` still belongs to the named file page.
    /// Acquire the mapping read guard before the leaf lock. Keep the backing
    /// classification stable through the accounting update.
    /// # C: O(log N)
    pub fn tear_file_page_if<F: FnOnce(&Vma) -> bool>(
        &self, va: UserVirtAddr, owner: &crate::FileRmap, page_index: u64, tear: F,
    ) -> bool {
        let tree = self.vmas.read();
        let Some(vma) = tree.find_containing(va) else { return false; };
        if !vma.file_rmap.as_ref().is_some_and(|known| core::ptr::eq(known.as_ref(), owner)) {
            return false;
        }
        let index = match &vma.backing {
            VmaBacking::File { off, .. } =>
                (off + va.as_u64() - vma.start.as_u64()) / hal::PAGE_SIZE_BYTES,
            _ => return false,
        };
        if index != page_index { return false; }
        let _pt = self.lock_page_table();
        if !tear(vma) { return false; }
        self.accounting.remove_pte(vma);
        true
    }

    /// Visit the live VMA tree while retaining its read lock.  Fault
    /// diagnostics use this instead of allocating a snapshot from the fault
    /// path, where an allocation would perturb the failure being observed.
    /// # C: O(N_vmas)
    #[cfg(any(feature = "debug-faultdiag", feature = "debug-vmahist"))]
    pub fn debug_visit_vmas(&self, f: &mut dyn FnMut(&Vma)) {
        let tree = self.vmas.read();
        for vma in tree.iter() { f(vma); }
    }

    /// Try to extend a `MAP_GROWSDOWN` VMA, Linux `expand_downwards`.
    ///
    /// `max_size` is the largest the WHOLE post-growth VMA may be and
    /// `max_grow` the largest increment this mm may still absorb — both
    /// precomputed by the caller from the faulting task's live `RLIMIT_STACK`
    /// and `RLIMIT_AS` (`acct_stack_growth`'s two rlimit tests). Passing the
    /// caps rather than the limits keeps the `RLIM_INFINITY` sentinel and the
    /// page truncation with the rlimit owner, so this stays mechanism.
    ///
    /// `STACK_GROW_MAX` remains the distance below the VMA a fault may land
    /// and still be read as a stack access (Linux's stack guard gap); it is
    /// NOT a growth cap, which is what `max_size` now is.
    /// # C: O(log N)
    pub fn try_grow_stack(&self, va: UserVirtAddr, max_size: u64, max_grow: u64) -> bool {
        let mut tree = self.vmas.write();
        let (cur_start, cur_end) = match tree.find_growsdown_above(va, STACK_GROW_MAX) {
            Some(v) => (v.start, v.end),
            None    => return false,
        };
        let new_start = UserVirtAddr::new(va.as_u64() & !(hal::PAGE_SIZE_BYTES - 1))
            .expect("va in user range");
        // `acct_stack_growth`: `size` is `vma->vm_end - address`, the whole
        // stack after the growth, and `grow` is the increment charged against
        // the address-space limit.
        if cur_end.as_u64().saturating_sub(new_start.as_u64()) > max_size { return false; }
        if cur_start.as_u64().saturating_sub(new_start.as_u64()) > max_grow { return false; }
        let grow = cur_start.as_u64() - new_start.as_u64();
        if tree.extend_growsdown_start(cur_start, new_start).is_err() { return false; }
        self.accounting.grow_vma(&mut tree, new_start, grow);
        true
    }

    /// Snapshot every VMA into a Vec for callers that need a stable
    /// view (e.g. /proc/self/maps). Read-locks the tree briefly.
    /// # C: O(N) clone
    /// madvise fork-behavior core: set/clear VmaFlags over `[start,
    /// start+len)` with boundary splits (Linux madvise_update_vma).
    /// # C: O(K log N)
    pub fn update_flags_range(&self, start: UserVirtAddr, len: usize,
                              set: VmaFlags, clear: VmaFlags) {
        let Some(end) = UserVirtAddr::new(start.as_u64().saturating_add(len as u64)) else { return };
        let locked_bytes = |tree: &VmaTree| tree.iter().filter(|v| {
            v.flags.contains(VmaFlags::LOCKED) && v.end.as_u64() > start.as_u64() && v.start.as_u64() < end.as_u64()
        }).map(|v| v.end.as_u64().min(end.as_u64()) - v.start.as_u64().max(start.as_u64())).sum::<u64>();
        let mut tree = self.vmas.write();
        let old_locked = locked_bytes(&tree);
        tree.update_flags_range(start, end, set, clear);
        let new_locked = locked_bytes(&tree);
        self.accounting.replace_locked_range(&mut tree, old_locked, new_locked);
    }

    /// How much of `[start, start+len)` is ALREADY `VM_LOCKED`, in BYTES.
    /// mlock's RLIMIT_MEMLOCK
    /// ladder subtracts this before rejecting, so re-locking a range that is
    /// already locked is not charged against the limit a second time — without
    /// it, an idempotent `mlock()` of the same buffer eventually fails.
    /// # C: O(N)
    pub fn locked_bytes_in_range(&self, start: UserVirtAddr, len: usize) -> u64 {
        let end = start.as_u64().saturating_add(len as u64);
        self.vmas.read().iter().filter(|v| {
            v.flags.contains(VmaFlags::LOCKED) && v.end.as_u64() > start.as_u64() && v.start.as_u64() < end
        }).map(|v| v.end.as_u64().min(end) - v.start.as_u64().max(start.as_u64())).sum()
    }

    /// # C: O(N)
    pub fn snapshot_vmas(&self) -> alloc::vec::Vec<Vma> {
        let g = self.vmas.read();
        g.iter().cloned().collect()
    }

    /// Apply Linux `PR_SET_VMA_ANON_NAME` to `[addr, addr + len)`. `len`
    /// rounds upward to a page exactly as `madvise_set_anon_name` does.
    /// # C: O(K log N)
    pub fn set_anon_vma_name(&self, addr: u64, len: u64,
                             name: Option<Arc<str>>) -> KResult<()> {
        if addr & (hal::PAGE_SIZE_BYTES - 1) != 0 { return Err(Error::Inval); }
        let rounded = len.checked_add(hal::PAGE_SIZE_BYTES - 1)
            .map(|n| n & !(hal::PAGE_SIZE_BYTES - 1)).ok_or(Error::Inval)?;
        if len != 0 && rounded == 0 { return Err(Error::Inval); }
        if rounded == 0 { return Ok(()); }
        let end = addr.checked_add(rounded).ok_or(Error::Inval)?;
        let start = UserVirtAddr::new(addr).ok_or(Error::Inval)?;
        let end = UserVirtAddr::new(end).ok_or(Error::Inval)?;
        self.vmas.write().set_anon_name_range(start, end, name)
    }

    /// Unmap any VMAs (or VMA fragments) intersecting `[addr, addr+len)`.
    /// Per `11§6`. PT walk + TLB shootdown + page free are out of scope
    /// here; this is the VMA-side bookkeeping only.
    /// # C: O(K + log N)
    pub fn munmap(&self, addr: UserVirtAddr, len: usize) -> KResult<()> {
        validate_len(len)?;
        validate_aligned(addr)?;
        let end = end_of_raw(addr, len as u64)?;
        let mut retired = crate::tree::RetiredVmas::new();
        let mut tree = self.vmas.write();
        self.munmap_locked(&mut tree, addr, end, &mut retired)
    }

    /// VMA-only unmap with the caller's write transaction still held.
    /// Page-table teardown remains the PMM owner's responsibility.
    pub(crate) fn munmap_locked(
        &self, tree: &mut VmaTree, addr: UserVirtAddr, end: u64, retired: &mut crate::tree::RetiredVmas,
    ) -> KResult<()> {
        // mseal(2): a sealed VMA anywhere in the range refuses the whole
        // unmap, before any split.
        if tree.any_sealed_raw_end(addr, end) { return Err(Error::Perm); }
        // Linux `vm_ops->may_split`: an object accounted per MAPPING refuses
        // an interior cut outright — two fragments carrying sizes and offsets
        // the charge was never taken for is exactly how a charge outlives its
        // release. Whole-VMA unmaps are unaffected.
        if tree.refuses_split_raw_end(addr, end) { return Err(Error::Inval); }
        self.detach_vma_range(tree, addr, end, retired);
        Ok(())
    }

    /// Account just the newly mapped suffix of an in-place remap expansion.
    pub(crate) fn expand_remap_locked(&self, tree: &mut VmaTree, vma: &Vma, end: UserVirtAddr) -> KResult<bool> {
        if vma.flags.contains(VmaFlags::SEALED) { return Err(Error::Perm); }
        if !matches!(vma.backing, VmaBacking::Anonymous | VmaBacking::File { .. }) { return Ok(false); }
        if tree.intersecting(vma.end, end.as_u64()).next().is_some() { return Ok(false); }
        if let VmaBacking::File { backing, .. } = &vma.backing {
            let huge = backing.huge_page_size();
            if huge != 0 && end.as_u64() % huge != 0 { return Err(Error::Inval); }
        }
        let suffix = vma.clone_subrange(vma.end, end);
        self.accounting.add_vma(tree, &suffix);
        tree.expand_end(vma.start, end);
        Ok(true)
    }

    /// Remove and account mappings while locked; the caller releases their files after unlocking.
    /// # C: O(K + log N)
    pub(super) fn detach_vma_range(&self, tree: &mut VmaTree, addr: UserVirtAddr, end: u64,
        retired: &mut crate::tree::RetiredVmas) {
        let first = retired.len();
        tree.remove_range_into(addr, end, retired);
        retired.for_each_from(first, |vma| self.accounting.remove_vma(tree, vma));
    }

}
