//! PTE-derived per-range resident and swap accounting for procfs.

use super::*;

const PAGE_BYTES: u64 = hal::PAGE_SIZE_BYTES;

/// Snapshot of one page-aligned user range. A page is counted in exactly one
/// of resident, swapped, or neither (unfaulted/hole) according to its current
/// leaf PTE. # C: O(pages × page-table walk depth)
#[derive(Copy, Clone, Default)]
pub struct RangeMemoryStats {
    pub resident_pages: u64,
    pub swapped_pages: u64,
}

/// Count present and swap PTEs in `[start,end)` while its owning page table is
/// stable. This is observation only: procfs never synthesizes residency from
/// VMA length. # C: O(pages × page-table walk depth)
pub fn range_memory_stats(as_: &AddressSpace, start: UserVirtAddr, end: UserVirtAddr) -> RangeMemoryStats {
    as_.with_live_page_table(|| range_stats_locked(as_, start, end)).unwrap_or_default()
}

fn range_stats_locked(as_: &AddressSpace, start: UserVirtAddr, end: UserVirtAddr) -> RangeMemoryStats {
    let hhdm = hhdm_offset();
    let mut out = RangeMemoryStats::default();
    let mut va = start.as_u64();
    while va < end.as_u64() {
        // SAFETY: the owning AS page-table lock is held and `hhdm` maps all
        // page-table frames; this is a read-only leaf translation walk.
        let present = unsafe { super::foreign::read_foreign_leaf_pa(as_.root_pa(), va, hhdm) }.is_some();
        if present {
            out.resident_pages += 1;
        } else {
            // SAFETY: the same locked live page-table root is inspected for
            // one architecture-encoded non-present swap PTE at this VA.
            let swapped = unsafe {
                #[cfg(target_arch = "x86_64")]
                { hal::pt_walker::swap_entry_4k_at_root::<hal_x86_64::vmm::PtWalkerX86>(as_.root_pa(), va, hhdm).is_some() }
                #[cfg(target_arch = "aarch64")]
                { hal::pt_walker::swap_entry_4k_at_root::<hal_aarch64::vmm::PtWalkerArm>(as_.root_pa(), va, hhdm).is_some() }
                #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                { false }
            };
            if swapped { out.swapped_pages += 1; }
        }
        va = match va.checked_add(PAGE_BYTES) { Some(next) => next, None => break };
    }
    out
}
