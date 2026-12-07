//! mlock-family owner for ANY address space (Linux `mlock_fixup` +
//! `mlock_vma_pages_range` + `__mm_populate`). VMM owns the `VM_LOCKED` flag;
//! this module applies it, moves already-present frames through the target
//! mm's own page tables (never the running CPU's), and populates the rest.
//! Newly faulted or swapped-in frames of a locked VMA are marked where they
//! are installed (`fault::resolve`, `swap_in`), so one VMA flag decides every
//! frame's lock state. mlock(2) family and NtLock/UnlockVirtualMemory (own or
//! remote process) all enter here.

use super::*;
use alloc::vec::Vec;
use vmm::{LockedSpan, MlockOutcome};

#[cfg(target_arch = "x86_64")]
type Walker = hal_x86_64::vmm::PtWalkerX86;
#[cfg(target_arch = "aarch64")]
type Walker = hal_aarch64::vmm::PtWalkerArm;

/// Move every present frame of `[start, end)` in `mm` to or from the
/// unevictable LRU according to its VMA's current `VM_LOCKED` bit.
/// # Lk: mm mapping read + PTE lock per page. # C: O((end-start)/PAGE)
fn mlock_present_pages(mm: &AddressSpace, start: u64, end: u64) {
    let hhdm = hhdm_offset();
    crate::mlock_pages::mlock_pages_range(start, end, |va, apply| {
        let Some(uva) = UserVirtAddr::new(va) else { return false };
        mm.with_mapping_pte(uva, |vma| {
            // Linux `vm_normal_folio`: raw-PFN and special mappings own no LRU frame.
            if matches!(vma.backing, VmaBacking::PhysRange { .. } | VmaBacking::Special) { return false; }
            // SAFETY: with_mapping_pte holds this mm's mapping read guard and PTE lock, so
            // every table reachable from root_pa stays live for this explicit-root walk.
            let Some((pa, _)) = (unsafe { hal::pt_walker::translate_4k_at_root::<Walker>(mm.root_pa(), va, hhdm) })
                else { return false };
            apply(pa, vma.flags.contains(VmaFlags::LOCKED));
            true
        }) == Some(true)
    }, |pa, locked| { let _ = crate::setup::set_lru_unevictable(pa, locked); });
}

/// Linux `apply_vma_lock_flags` + `mlock_vma_pages_range`: set `VM_LOCKED_MASK`
/// to `add` over the page-aligned range of `mm`, then transition its present
/// frames. `VmaFlags::empty()` is munlock. A partial walk (hole) still
/// transitions the VMAs it changed. # C: O(len/PAGE + K log N)
pub fn mlock_fixup(mm: &AddressSpace, start: UserVirtAddr, len: usize, add: VmaFlags) -> MlockOutcome {
    let out = mm.apply_vma_lock_flags(start, len, add);
    mlock_present_pages(mm, start.as_u64(), start.as_u64().saturating_add(len as u64));
    out
}

/// Linux `apply_mlockall_flags(flags)`; returns the spans now locked.
/// # C: O(mapped pages)
pub fn mlockall(mm: &AddressSpace, future: bool, current: bool, onfault: bool) -> Vec<LockedSpan> {
    let spans = mm.apply_mlockall_flags(future, current, onfault);
    for s in &spans { mlock_present_pages(mm, s.start.as_u64(), s.start.as_u64().saturating_add(s.len as u64)); }
    spans
}

/// munlockall(2) = `apply_mlockall_flags(0)`. # C: O(mapped pages)
pub fn munlockall(mm: &AddressSpace) {
    for s in mm.munlock_all() { mlock_present_pages(mm, s.start.as_u64(), s.start.as_u64().saturating_add(s.len as u64)); }
}

/// Linux `__mm_populate` over the spans a lock transition reported, for any
/// mm. `MLOCK_ONFAULT` spans are skipped: their frames lock as they fault.
/// Frames installed here are marked unevictable by the fault path.
/// # Sleeps: yes (fault-in). # C: O(sum(len)/PAGE)
pub fn mm_populate(mm: &AddressSpace, spans: &[LockedSpan]) -> Result<(), vmm::Error> {
    for span in spans.iter().filter(|s| !s.onfault) {
        let end = span.start.as_u64().saturating_add(span.len as u64);
        for vma in mm.snapshot_vmas() {
            let s = core::cmp::max(span.start.as_u64(), vma.start.as_u64());
            let e = core::cmp::min(end, vma.end.as_u64());
            if s >= e { continue; }
            let uva = UserVirtAddr::new(s).ok_or(vmm::Error::NoMem)?;
            super::mmap::populate_range(mm, uva, (e - s) as usize, vma.prot)?;
        }
    }
    Ok(())
}
