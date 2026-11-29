use core::ops::Range;
use vmm::AddressSpace;
use hal::{MmuOps, Va};
#[cfg(target_arch = "x86_64")]
use hal::pt_walker::PtWalker;
#[cfg(target_arch = "x86_64")]
use hal_x86_64::{mmu_ops::X86Mmu as Mmu, vmm::PtWalkerX86 as Walker};
#[cfg(target_arch = "aarch64")]
use hal_aarch64::mmu_ops::ArmMmu as Mmu;

pub(super) fn flush_user_range(mm: &AddressSpace, range: Range<u64>) {
    let pages = (range.end - range.start) / hal::PAGE_SIZE_BYTES;
    let full = pages > hal::tlb::SINGLE_PAGE_FLUSH_CEILING as u64;
    // x86 uses untagged process translations. A CR3 switch invalidates the
    // previous mm locally. ARM's VA invalidation already broadcasts on the
    // inner-shareable domain, including CPUs executing a foreign target mm.
    #[cfg(target_arch = "x86_64")]
    let local = {
        // SAFETY: the x86 kernel may read its active user root at CPL0.
        unsafe { Walker::read_pt_base(range.start) == mm.root_pa() }
    };
    #[cfg(target_arch = "aarch64")]
    let local = true;
    if local {
        if full {
            #[cfg(target_arch = "x86_64")]
            Mmu::flush_all_local();
            #[cfg(target_arch = "aarch64")]
            hal_aarch64::flush_user_asid(0);
        }
        else {
            for va in range.clone().step_by(hal::PAGE_SIZE_BYTES as usize) {
                // SAFETY: kernel execution with a canonical aligned user VA.
                unsafe { Mmu::flush_va(Va(va)); }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let mask = mm.cpumask_full();
        if full { hal::tlb::shootdown_others_all(mask.as_words()); }
        else { hal::tlb::shootdown_others_range(range.start, range.end, mask.as_words()); }
    }
    #[cfg(target_arch = "aarch64")]
    let _ = mm;
}
