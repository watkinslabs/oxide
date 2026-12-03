//! PMM object runs: every frame carries its own reference, so a mapping VMA
//! keeps its page after the object released the run.

use super::super::math::DUMB_PAGE_SIZE;

/// Contiguous object-owned run of `2^order` pages. # C: O(2^order)
pub(crate) fn alloc_object_pages(order: u8) -> Option<u64> { pmm::setup::alloc_contig_object(pmm::Order(order)) }

pub(crate) fn free_buf_pages(pa: u64, order: u8) {
    // Host3d blobs carry no guest backing.
    if pa == 0 { return; }
    // Reached only from `release_object` handing back the run after the LAST
    // handle and mmap reference went away.
    // SAFETY: `pa`/`order` name the `alloc_contig_object` run this dumb buffer
    // was created with, and the per-frame drop frees only at refcount zero, so a
    // still-mapped VMA — which holds one object ref per page — keeps its page.
    unsafe {
        let frames = 1u64 << order;
        for i in 0..frames {
            pmm::setup::dec_object_ref_and_maybe_free_frame(pa + i * DUMB_PAGE_SIZE);
        }
    }
}
