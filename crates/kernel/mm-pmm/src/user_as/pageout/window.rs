//! Short, nonblocking page-table transactions bracketing swap I/O.
use alloc::sync::Arc;
use alloc::vec::Vec;
use hal::UserVirtAddr;
use vmm::{AddressSpace, VmaBacking, VmaFlags};

const PAGE_BYTES: u64 = hal::PAGE_SIZE_BYTES;

#[cfg(target_os = "oxide-kernel")]
use super::{hhdm_offset, flush_reclaim_mapping};
#[cfg(target_os = "oxide-kernel")]
use crate::setup::{frame_mapcount, frame_refcount};
#[cfg(not(target_os = "oxide-kernel"))]
use tests::{hhdm_offset, flush_reclaim_mapping, frame_mapcount, frame_refcount};

#[cfg(target_arch = "x86_64")]
type Walker = hal_x86_64::vmm::PtWalkerX86;
#[cfg(target_arch = "aarch64")]
type Walker = hal_aarch64::vmm::PtWalkerArm;
use hal::pt_walker::PtWalker;

pub(super) struct ReclaimPte { pub mm: Arc<AddressSpace>, pub va: UserVirtAddr }

/// Release lock guards in reverse acquisition order, including early returns.
struct Guards<G>(Vec<G>);
impl<G> Drop for Guards<G> {
    fn drop(&mut self) { while self.0.pop().is_some() {} }
}

/// Freeze a complete, verified set of aliases just for the memory copy or
/// publication. Contention declines reclaim. No allocation or I/O occurs
/// inside the locked window. Fork, permission changes, teardown and new pins
/// invalidate an earlier snapshot unless the complete live state still agrees.
pub(super) fn with_frozen_page(family: &Arc<vmm::AnonVma>, index: u64, pa: u64, ptes: &[ReclaimPte], image: &mut [u8],
                    entry: Option<hal::pt_walker::SwapEntry>) -> bool {
    let mut layouts = Guards(Vec::new());
    let mut tables = Guards(Vec::new());
    let mut leaves = Vec::new();
    if layouts.0.try_reserve_exact(ptes.len()).is_err()
        || tables.0.try_reserve_exact(ptes.len()).is_err() || leaves.try_reserve_exact(ptes.len()).is_err() { return false; }
    for same_mm in ptes.chunk_by(|a, b| a.mm.root_pa() == b.mm.root_pa()) {
        let mm = &same_mm[0].mm;
        let Some(layout) = mm.try_write_reclaim_vmas() else { return false; };
        layouts.0.push((mm, layout));
    }
    for (mm, _) in &layouts.0 {
        let Some(pt) = mm.try_reclaim_pt() else { return false; };
        tables.0.push(pt);
    }
    let count = frame_mapcount(pa);
    if count as usize != ptes.len() || count.checked_add(1) != Some(frame_refcount(pa)) { return false; }
    for pte in ptes {
        let owner = layouts.0.binary_search_by_key(&pte.mm.root_pa(), |(mm, _)| mm.root_pa()).expect("reclaim layout owner");
        let Some(vma) = layouts.0[owner].1.find_containing(pte.va) else { return false; };
        if vma.anon_page_index(pte.va) != Some(index) || !matches!(vma.backing, VmaBacking::Anonymous) || vma.flags.contains(VmaFlags::LOCKED)
            || !vma.anon_vma.as_ref().is_some_and(|av| Arc::ptr_eq(av, family)) { return false; }
        // SAFETY: the mapping and page-table guards pin every table in this exact root.
        let Some(raw) = (unsafe { hal::pt_walker::read_leaf_4k_at_root::<Walker>(
            pte.mm.root_pa(), pte.va.as_u64(), hhdm_offset()) }) else { return false; };
        if !Walker::is_valid(raw) || raw & Walker::PHYS_MASK != pa { return false; }
        leaves.push((vma, raw));
    }
    for (pte, (_, raw)) in ptes.iter().zip(&leaves) {
        let protected = Walker::leaf_wrprotect(*raw);
        if protected != *raw {
            set_leaf_writable(pte, pa, false);
            flush_reclaim_mapping(&pte.mm, pte.va.as_u64());
        }
    }
    // SAFETY: the LRU pin retains this frame. Every verified user alias is
    // read-only with its invalidation completed, and the refcount excluded extra pins.
    let bytes = unsafe { core::slice::from_raw_parts((hhdm_offset() + pa) as *const u8, PAGE_BYTES as usize) };
    let valid = match entry { None => { image.copy_from_slice(bytes); true }, Some(_) => bytes == image };
    for (pte, (vma, raw)) in ptes.iter().zip(leaves) {
        if let Some(slot) = entry.filter(|_| valid) {
            // SAFETY: all source PTEs were verified under these same guards.
            let old = unsafe { hal::pt_walker::replace_present_4k_with_swap_if_pa_at_root::<Walker>(
                pte.mm.root_pa(), pte.va.as_u64(), pa, slot, hhdm_offset()) };
            crate::kassert!(old.is_some(), "frozen reclaim leaf changed");
            pte.mm.account_present_to_swap(vma);
            flush_reclaim_mapping(&pte.mm, pte.va.as_u64());
        } else if Walker::leaf_wrprotect(raw) != raw {
            set_leaf_writable(pte, pa, true);
            flush_reclaim_mapping(&pte.mm, pte.va.as_u64());
        }
    }
    valid
}

fn set_leaf_writable(pte: &ReclaimPte, pa: u64, writable: bool) {
    // SAFETY: the mapping and PTE guards own this verified leaf. Write is
    // restored only when this operation removed it from the original raw leaf.
    let ok = unsafe { hal::pt_walker::set_leaf_writable_if_pa_at_root::<Walker>(
        pte.mm.root_pa(), pte.va.as_u64(), pa, writable, hhdm_offset()) };
    crate::kassert!(ok, "frozen reclaim leaf changed permissions");
}

#[cfg(test)]
#[path = "window_tests.rs"]
mod tests;
