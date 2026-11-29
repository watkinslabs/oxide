//! Re-arm the shared page's write fault before copying it to disk.

use hal::pt_walker::{self, PtWalker};

/// Write-protect the shared leaves of a locked cache frame. Existing writable
/// translations are shot down before the writeback copy. In-flight faults
/// revalidate against the same owner before installing their selected frame.
/// # C: O(file VMAs + mapped leaves)
pub fn clean_file_page_mappings(pa: u64, index: u64) {
    let Some(owner) = crate::setup::file_rmap_for_pa(pa) else { return; };
    owner.invalidate_fault_frames();
    let _ = owner.walk_page(index, |mm, va| {
        let changed = {
            let _pt = mm.lock_page_table();
            let Some(uva) = hal::UserVirtAddr::new(va) else { return; };
            let Some(vma) = mm.find_vma(uva) else { return; };
            if !vma.flags.contains(vmm::VmaFlags::SHARED)
                || !vma.file_rmap.as_ref().is_some_and(|rmap| alloc::sync::Arc::ptr_eq(rmap, &owner)) {
                return;
            }
            let vmm::VmaBacking::File { off, .. } = vma.backing else { return; };
            if (off + va - vma.start.as_u64()) / hal::PAGE_SIZE_BYTES != index { return; }
            #[cfg(target_arch = "x86_64")]
            type Walker = hal_x86_64::vmm::PtWalkerX86;
            #[cfg(target_arch = "aarch64")]
            type Walker = hal_aarch64::vmm::PtWalkerArm;
            // SAFETY: the Arc owns the live root, its PTE lock serializes leaf
            // replacement, and the caller owns the locked, pinned cache frame.
            unsafe { write_protect_leaf::<Walker>(mm.root_pa(), va, pa, super::direct_map_base()) }
        };
        #[cfg(target_os = "oxide-kernel")]
        if changed { crate::user_as::flush_reclaim_mapping(&mm, va); }
        #[cfg(not(target_os = "oxide-kernel"))]
        let _ = changed; // Hosted page tables have no CPU TLB.
    });
}

unsafe fn write_protect_leaf<W: PtWalker>(root: u64, va: u64, pa: u64, hhdm: u64) -> bool {
    loop {
        // SAFETY: the caller holds this root's page-table lock and the HHDM maps its tables.
        let Some(raw) = (unsafe { pt_walker::read_leaf_4k_at_root::<W>(root, va, hhdm) }) else { return false; };
        if !W::is_valid(raw) || raw & W::PHYS_MASK != pa { return false; }
        let protected = W::leaf_wrprotect(raw);
        if protected == raw { return false; }
        // SAFETY: the PTE lock and exact raw descriptor keep private COW and remapped frames untouched.
        if unsafe { pt_walker::swap_leaf_if_4k_at_root::<W>(root, va, raw, protected, hhdm) } { return true; }
    }
}
