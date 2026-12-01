//! Re-arm the shared page's write fault before copying it to disk.

use hal::pt_walker::{self, PtWalker};

/// Write-protect the shared leaves of a locked cache frame. Existing writable
/// translations are shot down before the writeback copy. In-flight faults
/// revalidate against the same owner before installing their selected frame.
/// # C: O(file VMAs + mapped leaves)
pub fn clean_file_page_mappings(pa: u64, index: u64) {
    let Some(owner) = crate::setup::file_rmap_for_pa(pa) else { return; };
    owner.invalidate_fault_frames();
    owner.clean_shared_page(index, |mm, va| {
        #[cfg(target_arch = "x86_64")]
        type Walker = hal_x86_64::vmm::PtWalkerX86;
        #[cfg(target_arch = "aarch64")]
        type Walker = hal_aarch64::vmm::PtWalkerArm;
        // SAFETY: the rmap walk pins the mm and stabilizes its writable shared
        // interval and PTE. The caller pins the cache frame until I/O completes.
        unsafe { write_protect_leaf::<Walker>(mm.root_pa(), va, pa, super::direct_map_base()) }
    }, |mm, va| {
        #[cfg(target_os = "oxide-kernel")]
        crate::user_as::flush_reclaim_mapping(mm, va);
        #[cfg(not(target_os = "oxide-kernel"))]
        let _ = (mm, va);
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
