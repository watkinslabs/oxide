// The per-arch names and the two leaf primitives the resolve paths share.
// Selected once here so no resolve path carries its own `#[cfg]` ladder.

#[cfg(target_arch = "aarch64")]
use hal::{MmuOps, Va};

#[cfg(target_arch = "x86_64")]
pub type Walker = hal_x86_64::vmm::PtWalkerX86;
#[cfg(target_arch = "aarch64")]
pub type Mmu = hal_aarch64::mmu_ops::ArmMmu;
#[cfg(target_arch = "aarch64")]
pub type Walker = hal_aarch64::vmm::PtWalkerArm;

/// The HHDM window every page-table and frame access goes through.
/// # C: O(1)
pub fn hhdm() -> u64 { pmm::user_as::hhdm_offset() }

/// Invalidate `va` on this CPU and on every peer running `mm`. A resolve that
/// flushed only locally would leave a peer CPU executing against the entry the
/// monitor just replaced.
/// # C: O(N_cpus)
pub fn flush(mm: &vmm::AddressSpace, va: u64) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: privileged local TLB invalidation of a user VA whose leaf this path just rewrote; legal at CPL=0.
    unsafe { hal_x86_64::flush_local_va(va); }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: privileged local TLB invalidation of a user VA whose leaf this path just rewrote; legal at EL1.
    unsafe { <Mmu as MmuOps>::flush_va(Va(va)); }
    mm.uffd_shootdown_range(va, va + hal::PAGE_SIZE_BYTES);
}

/// Raw leaf for `va`, or `None` when no table covers it.
/// # C: O(walk depth)
pub fn leaf(mm: &vmm::AddressSpace, va: u64) -> Option<u64> {
    // SAFETY: the caller holds this address space's page-table lock for the duration of the resolve, so no table along the walk can be freed; HHDM covers page-table memory and the walk only reads.
    unsafe { hal::pt_walker::read_leaf_4k_at_root::<Walker>(mm.root_pa(), va, hhdm()) }
}

/// Materialize a base-page slot before the short PTE commit. Allocate typed
/// page-table frames outside P so a memcg charge or direct reclaim may sleep.
/// Each retry can consume one missing level. A racing installer keeps its PTE.
pub fn ensure_slot(mm: &vmm::AddressSpace, va: u64) -> Result<(), syscall::errno::Errno> {
    use hal::pt_walker::{map_at_level_with_root, WalkErr};
    use syscall::errno::Errno;
    let mut spare = None;
    let result = loop {
        let walk = {
            let _pt = mm.lock_page_table();
            if leaf(mm, va).is_some() { break Ok(()); }
            // SAFETY: the mmap guard pins the mapping, P pins the path, and
            // every supplied frame is charged to this root and owned by the walker.
            unsafe { map_at_level_with_root::<Walker, _>(mm.root_pa(), va, 3, 0,
                hhdm(), &mut || spare.take()) }
        };
        match walk {
            Ok(()) => break Ok(()),
            Err(WalkErr::AllocFailed) => match pmm::setup::alloc_page_table_frame(mm.root_pa()) {
                Some(pa) => spare = Some(pa),
                None => break Err(Errno::Enomem),
            },
            Err(_) => break Err(Errno::Eexist),
        }
    };
    if let Some(pa) = spare {
        // SAFETY: an unused spare was never linked into a page-table tree.
        unsafe { pmm::setup::free_one_frame(pa); }
    }
    result
}
