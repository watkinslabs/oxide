use super::*;
use crate::tlb_gather::{GatherOps, TlbGather};
use hal::pt_walker::{MigrationEntry, PtWalker, SwapEntry};
use syscall::errno::Errno;

mod walk;

#[cfg(target_arch = "x86_64")]
type Walker = hal_x86_64::vmm::PtWalkerX86;
#[cfg(target_arch = "aarch64")]
type Walker = hal_aarch64::vmm::PtWalkerArm;
const PAGE_ALIGN_MASK: u64 = !(hal::PAGE_SIZE_BYTES - 1);

/// Each cleared leaf transfers exactly its mapping reference to the gather.
/// Device PFNs and software markers have no frame reference.
#[derive(Clone, Copy)]
enum Retired {
    Frame { pa: u64, size: hal::PageSize },
    Swap(SwapEntry),
    Migration(MigrationEntry),
    NoRef,
}

struct Zap<'a> {
    mm: &'a AddressSpace,
    vma: &'a vmm::Vma,
    hhdm: u64,
    step: u64,
    end: u64,
    first: u64,
    last: u64,
}

impl GatherOps<Retired> for Zap<'_> {
    fn tear_leaf(&mut self, va: u64) -> Option<Retired> {
        use hal::pt_walker::take_leaf_step_if;
        let _pt = self.mm.lock_page_table();
        #[cfg(feature = "debug-syscost")]
        let started = crate::unmapcost::now_ns();
        // SAFETY: zap_range holds the mmap writer, this guard excludes PTE
        // writers and the target root stays live through the entire batch.
        let step = unsafe { take_leaf_step_if::<Walker>(self.mm.root_pa(), va, self.end, self.hhdm, |raw, _|
            Walker::is_valid(raw) || Walker::unpack_swap_entry(raw).is_some() ||
            Walker::unpack_migration_entry(raw).is_some() || Walker::unpack_pte_marker(raw).is_some()) };
        self.step = step.next_va - va;
        let taken = step.removed;
        #[cfg(feature = "debug-syscost")]
        crate::unmapcost::walk(started, taken.is_some());
        let (raw, level) = taken?;
        #[cfg(feature = "debug-syscost")]
        let started = crate::unmapcost::now_ns();
        let retired = if Walker::is_valid(raw) {
            let size = match level { 1 => hal::PageSize::P1G, 2 => hal::PageSize::P2M, _ => hal::PageSize::P4K };
            self.step = size.bytes();
            self.mm.account_pte_remove(self.vma);
            let pa = raw & Walker::PHYS_MASK & !(size.bytes() - 1);
            if self.vma.owns_device_frame(va, pa) { Retired::NoRef }
            else { Retired::Frame { pa, size } }
        } else if let Some(entry) = Walker::unpack_swap_entry(raw) {
            self.mm.account_swap_remove();
            Retired::Swap(entry)
        } else if let Some(entry) = Walker::unpack_migration_entry(raw) {
            self.mm.account_pte_remove(self.vma);
            Retired::Migration(entry)
        } else { Retired::NoRef };
        #[cfg(feature = "debug-syscost")]
        crate::unmapcost::account(started);
        self.first = self.first.min(va);
        self.last = va + self.step;
        #[cfg(feature = "debug-fwm")]
        if let Retired::Frame { pa, .. } = retired {
            drop(_pt);
            if crate::setup::frame_refcount(pa) <= 1 && crate::setup::fwm_peer_maps(va, pa, self.mm.root_pa(), self.hhdm) != 0 {
                klog::write_raw(b"[FWM-ZAP] va="); klog::write_hex_u64(va);
                klog::write_raw(b" pa="); klog::write_hex_u64(pa); klog::write_raw(b"\n");
            }
        }
        Some(retired)
    }

    fn invalidate_local(&mut self, va: u64) {
        // SAFETY: x86 switches untagged CR3 on mm switch. ARM's VA invalidation
        // broadcasts to the inner-shareable domain for the kernel's user ASID.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            hal_x86_64::flush_local_va(va);
            #[cfg(target_arch = "aarch64")]
            hal_aarch64::flush_local_va(va);
        }
    }

    fn shootdown_others(&mut self, _: cpu::CpuMask) {
        let mask = self.mm.cpumask_full();
        if (self.last - self.first) / hal::PAGE_SIZE_BYTES > hal::tlb::SINGLE_PAGE_FLUSH_CEILING as u64 {
            hal::tlb::shootdown_others_all(mask.as_words());
        } else {
            hal::tlb::shootdown_others_range(self.first, self.last, mask.as_words());
        }
        self.first = u64::MAX;
    }

    fn free_frame(&mut self, retired: Retired) {
        match retired {
            // SAFETY: the gather has acknowledged every translation before releasing the reference.
            Retired::Frame { pa, size } => unsafe { walk::release_leaf_frame(pa, size); },
            Retired::Swap(entry) => { let _ = crate::swap::free_page(entry); }
            Retired::Migration(marker) => if let Some(pa) = vmm::migration_drop_marker_mapping(marker) {
                // SAFETY: the last marker participant owns the original mapping reference.
                unsafe { crate::setup::rmap_aware_dec_and_maybe_free(pa); }
            },
            Retired::NoRef => {}
        }
    }
}

/// Clear leaves in a validated span while the caller holds the target mmap writer.
/// # C: O(page-table nodes + mapped leaves + invalidations)
pub fn zap_vma_leaves(mm: &AddressSpace, vma: &vmm::Vma, span: core::ops::Range<u64>) {
    let mut ops = Zap { mm, vma, hhdm: hhdm_offset(), step: 0, end: span.end, first: u64::MAX, last: 0 };
    let mut gather = TlbGather::new(mm.cpumask_full());
    let mut va = span.start;
    while va < span.end {
        ops.step = hal::PAGE_SIZE_BYTES;
        gather.unmap_one(&mut ops, va);
        va += ops.step;
    }
    gather.finish(&mut ops);
}

fn zap(mm: &AddressSpace, addr: u64, len: u64, detach: bool) -> i64 {
    if !detach && addr == 0 { return -i64::from(Errno::Einval.as_i32()); }
    let range = match validate_munmap_range(addr, len) { Ok(r) => r, Err(errno) => return errno };
    #[cfg(any(feature = "debug-mount", feature = "debug-syscall"))]
    if cfg!(feature = "debug-mount") || (0x7ffff6000000..0x7ffff8000000).contains(&addr) {
        klog::write_raw(if detach { b"[ZAPMUNMAP] addr=" } else { b"[ZAPEVICT] addr=" });
        klog::write_hex_u64(addr); klog::write_raw(b" len="); klog::write_hex_u64(len); klog::write_raw(b"\n");
    }
    #[cfg(feature = "debug-syscost")]
    let (started, mut leaf_ns) = (crate::unmapcost::now_ns(), 0u64);
    let result = mm.zap_range(range.start, range.len_aligned, detach, |vma, span| {
        #[cfg(feature = "debug-syscost")]
        let leaf_start = crate::unmapcost::now_ns();
        zap_vma_leaves(mm, vma, span);
        #[cfg(feature = "debug-syscost")]
        { leaf_ns += crate::unmapcost::now_ns().saturating_sub(leaf_start); }
    });
    #[cfg(feature = "debug-syscost")]
    crate::unmapcost::vma(started.saturating_add(leaf_ns));
    match result {
        Ok(()) => 0,
        Err(vmm::Error::Perm) => -i64::from(Errno::Eperm.as_i32()),
        Err(_) => -i64::from(Errno::Einval.as_i32()),
    }
}

/// All range zaps operate on the owning mm and its real page-table root.
pub fn evict_foreign_pages_in_range(target: &AddressSpace, addr: u64, len: u64) -> i64 {
    zap(target, addr, len, false)
}

pub fn evict_pages_in_range(addr: u64, len: u64) -> i64 {
    walk::with_zap_target(|mm| zap(mm, addr, len, false)).unwrap_or(-i64::from(Errno::Enosys.as_i32()))
}

pub fn glue_munmap(addr: u64, len: u64) -> i64 {
    walk::with_zap_target(|mm| zap(mm, addr, len, true)).unwrap_or(-i64::from(Errno::Enosys.as_i32()))
}

pub fn munmap_in(mm: &AddressSpace, base: UserVirtAddr, len: usize) -> Result<(), ()> {
    match zap(mm, base.as_u64(), len as u64, true) { 0 => Ok(()), _ => Err(()) }
}
