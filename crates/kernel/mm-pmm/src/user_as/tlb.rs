use core::ops::Range;
use vmm::AddressSpace;
use hal::{MmuOps, Va};
#[cfg(target_arch = "x86_64")]
use hal::pt_walker::PtWalker;
#[cfg(target_arch = "x86_64")]
use hal_x86_64::{mmu_ops::X86Mmu as Mmu, vmm::PtWalkerX86 as Walker};
#[cfg(target_arch = "aarch64")]
use hal_aarch64::mmu_ops::ArmMmu as Mmu;

#[cfg(target_arch = "x86_64")]
fn active_here(mm: &AddressSpace) -> bool {
    // SAFETY: CPL0 may read the current user root. Caller pins the CPU
    // through the local flush and selection of the remote shootdown targets.
    unsafe { Walker::read_pt_base(0) == mm.root_pa() }
}

pub(super) fn flush_user_mm(mm: &AddressSpace) {
    #[cfg(target_arch = "x86_64")]
    {
        let _cpu = sched::preempt::PreemptGuard::new();
        if active_here(mm) { Mmu::flush_all_local(); }
        hal::tlb::shootdown_others_all(mm.cpumask_full().as_words());
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = mm;
        hal_aarch64::flush_user_asid(0);
    }
}

pub(super) fn flush_user_range(mm: &AddressSpace, range: Range<u64>) {
    let pages = (range.end - range.start) / hal::PAGE_SIZE_BYTES;
    if pages > hal::tlb::SINGLE_PAGE_FLUSH_CEILING as u64 {
        flush_user_mm(mm);
        return;
    }
    #[cfg(target_arch = "x86_64")]
    let _cpu = sched::preempt::PreemptGuard::new();
    #[cfg(target_arch = "x86_64")]
    let local = active_here(mm);
    #[cfg(target_arch = "aarch64")]
    let local = true;
    if local {
        for va in range.clone().step_by(hal::PAGE_SIZE_BYTES as usize) {
            // SAFETY: kernel execution with a canonical aligned user VA.
            unsafe { Mmu::flush_va(Va(va)); }
        }
    }
    #[cfg(target_arch = "x86_64")]
    hal::tlb::shootdown_others_range(range.start, range.end, mm.cpumask_full().as_words());
}
