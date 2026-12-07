use hal::{MmuOps, Pa, PageFlags, PageSize, Va};

use super::super::AddressSpace;
use crate::vma::Vma;

pub(super) fn vma_matches(live: &Vma, expected: &Vma) -> bool {
    let same_anon = match (&live.anon_vma, &expected.anon_vma) {
        (Some(a), Some(b)) => alloc::sync::Arc::ptr_eq(a, b),
        (None, None) => true,
        _ => false,
    };
    let same_file = match (&live.vm_file, &expected.vm_file) {
        (Some(a), Some(b)) => crate::vma::VmaFileRef::ptr_eq(a, b),
        (None, None) => true,
        _ => false,
    };
    live.start == expected.start && live.end == expected.end
        && live.prot == expected.prot && live.may_prot == expected.may_prot && live.pkey == expected.pkey
        && crate::uffd::uffd_ptr_eq(&live.uffd, &expected.uffd)
        && live.flags == expected.flags && live.backing == expected.backing && same_anon && same_file
}

impl AddressSpace {
    /// Publish a demand-fault leaf only while its slot is still absent.
    ///
    /// File faults deliberately perform backing I/O before reaching this
    /// boundary.  A sibling in the same mm can install the same address while
    /// that I/O sleeps, so a lockless translate followed by `M::map` is not a
    /// valid recheck: `M::map` replaces a present leaf by design.  Linux holds
    /// the PTE lock for its final `pte_none` test and install; this is the
    /// per-mm equivalent. Revalidate the captured VMA under the mapping read
    /// guard before taking the page-table lock.
    ///
    /// Returns `true` only when this call installed `pa`.  A `false` result
    /// leaves the winner's mapping untouched; the caller must release its
    /// speculative frame or mapping reference.
    ///
    /// # SAFETY
    /// `va` and `pa` obey `MmuOps::map` alignment/lifetime requirements.  The
    /// caller owns `pa` until this returns true.
    pub(super) unsafe fn map_if_absent<M: MmuOps>(
        &self,
        expected: &Vma,
        va: Va,
        pa: Pa,
        flags: PageFlags,
        size: PageSize,
    ) -> crate::KResult<bool> {
        // SAFETY: caller transfers the aligned leaf and mapping reference.
        unsafe { self.map_if_absent_when::<M>(expected, va, pa, flags, size, || true) }
    }

    /// The final backing check shares the PTE lock with invalidation.
    /// # SAFETY: same frame lifetime and alignment as map_if_absent.
    pub(super) unsafe fn map_if_absent_when<M: MmuOps>(
        &self, expected: &Vma, va: Va, pa: Pa, flags: PageFlags, size: PageSize,
        current: impl Fn() -> bool,
    ) -> crate::KResult<bool> {
        // SAFETY: the caller owns the mapping reference for this installation.
        unsafe { self.commit_fault_leaf::<M>(expected, va, pa, flags, size, current, |_| {}) }
    }

    /// Complete non-sleeping reference and rmap bookkeeping while the installed leaf is stable.
    /// # Safety
    /// The caller owns the aligned frame and a reference suitable for the requested leaf.
    pub(super) unsafe fn commit_fault_leaf<M: MmuOps>(
        &self, expected: &Vma, va: Va, pa: Pa, flags: PageFlags, size: PageSize,
        current: impl Fn() -> bool, mut installed: impl FnMut(&Vma),
    ) -> crate::KResult<bool> {
        hal::table_frames::with_spare(self.root_pa(), |spare| {
            let tree = self.vmas.read();
            let Some(address) = hal::UserVirtAddr::new(va.0) else { return Ok(false) };
            let Some(live) = tree.find_containing(address) else { return Ok(false) };
            if !vma_matches(live, expected) { return Ok(false); }
            let _pt = self.lock_page_table();
            // SAFETY: the mapping guard pins the live range and the PTE lock covers this walk and install.
            let available = unsafe { M::fault_slot_available(self.root_pa(), va, size, flags.contains(PageFlags::UFFD_WP)) };
            if !available || !current() {
                return Ok(false);
            }
            // SAFETY: the held per-mm lock serializes the empty-slot check and
            // install. The CPU running a prefault can own a different translation root.
            unsafe { M::map_at(self.root_pa(), va, pa, flags, size, spare)?; }
            self.accounting.install_pte(live);
            installed(live);
            Ok(true)
        }).map_err(crate::map_walk_error)
    }
}
