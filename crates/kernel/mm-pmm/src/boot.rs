//! Boot-time helpers the kernel wires in (docs/56): the kalloc grow
//! callback (pages from the buddy allocator when the static heap dries)
//! and the memmap dump. The logic lives here in the memory manager; the
//! kernel only installs/calls it.
#[cfg(target_os = "oxide-kernel")]
use crate::{setup, Order, PageFlags};
#[cfg(target_os = "oxide-kernel")]
use core::sync::atomic::Ordering;
#[cfg(target_os = "oxide-kernel")]
const MIB: usize = 1024 * 1024;

/// Memcg a kernel-heap growth is charged to (Linux `active_memcg`): the
/// CPU's allocation context in task context; the root in hard-IRQ or softirq
/// context, never the interrupted task's cgroup. # C: O(1)
pub fn heap_growth_memcg(context_memcg: u64, in_task: bool) -> u64 {
    if in_task { context_memcg } else { cgroup::ROOT_CGROUP }
}

/// kalloc grow callback (matches `kalloc::GrowFn`): allocate a
/// power-of-two run (≥1 MiB) from the buddy allocator, return its HHDM VA
/// + size, else None. Mirrors Linux `__get_free_pages(GFP_KERNEL)`.
/// # C: O(MAX_ORDER) bounded
#[cfg(target_os = "oxide-kernel")]
pub fn kalloc_grow(min_extra: usize, memcg: u64) -> Option<(usize, usize)> {
    let pmm = setup::pmm_static()?;
    let hhdm = crate::user_as::hhdm_offset();
    if hhdm == 0 { return None; }
    const PAGE_SIZE: usize = hal::PAGE_SIZE_BYTES as usize;
    const PAGES_PER_MIB: usize = MIB / PAGE_SIZE;
    let mut pages = min_extra.div_ceil(PAGE_SIZE);
    if pages == 0 { pages = 1; }
    if !pages.is_power_of_two() { pages = pages.next_power_of_two(); }
    if pages < PAGES_PER_MIB { pages = PAGES_PER_MIB; }
    let order = pages.trailing_zeros() as u8;
    let bytes = (pages * PAGE_SIZE) as u64;
    let memcg = heap_growth_memcg(memcg, sched::preempt::in_task());
    // Growth runs with IRQs off, possibly inside a TREE or other spinlock
    // section: it charges atomically (no reclaim, no hierarchy lock).
    if memcg != cgroup::NO_MEMCG
        && !cgroup::try_charge_memory_atomic(memcg, cgroup::MemoryKind::SlabUnreclaimable, bytes) {
        return None;
    }
    let pfn = match pmm.alloc(Order(order)) {
        Ok(pfn) => pfn,
        Err(_) => {
            if memcg != cgroup::NO_MEMCG {
                cgroup::uncharge_memory(memcg, cgroup::MemoryKind::SlabUnreclaimable, bytes);
            }
            return None;
        }
    };
    // Heap arenas are permanent PMM allocations.  Classify every constituent
    // frame before handing the run to kalloc: generic object/page free paths
    // must never be able to return it to the buddy.  This is the same single
    // struct-page ownership truth used for PageSlab in Linux.
    let meta = setup::page_meta().expect("PMM heap growth before PageMeta publication");
    for offset in 0..pages as u64 {
        let frame = hal::Pfn(pfn.0 + offset);
        let page = meta.get(frame).expect("PMM heap growth outside PageMeta range");
        assert_eq!(page.refcount.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire), Ok(0),
            "PMM heap growth received referenced frame");
        let old = page.flags.fetch_or(PageFlags::KHEAP.bits(), Ordering::AcqRel);
        assert_eq!(old & PageFlags::KHEAP.bits(), 0, "PMM heap growth received KHEAP frame");
        // `free_one_frame` scrubs mapcount/mapping on every mechanical free
        // path, but `free_contig` does not — a frame freed through it while
        // still (wrongly) mapped would carry a live PTE straight into the
        // kernel heap. refcount==0 alone doesn't catch that: a caller-side
        // refcount/mapcount pairing bug can zero refcount while mapcount
        // stays nonzero. Assert both are clean before this frame becomes
        // heap-backing memory — turns a silent "dirty frame in the heap"
        // into a located panic naming the frame, not a random downstream
        // victim three allocations later.
        assert_eq!(page.mapcount.load(Ordering::Acquire), 0, "PMM heap growth received mapped frame");
        assert!(page.mapping.load(Ordering::Acquire).is_null(), "PMM heap growth received frame with live mapping");
    }
    let pa = (pfn.0 as usize) * PAGE_SIZE;
    let va = hhdm.wrapping_add(pa as u64) as usize;
    Some((va, pages * PAGE_SIZE))
}

/// `kalloc::CorruptionProbeFn` callback: given the VA of a free-list node
/// `HoleList::validate`/`try_merge` found corrupted, check whether its
/// backing physical frame's struct-page metadata looks abnormal (mapped
/// somewhere, referenced, or missing the KHEAP classification a kalloc
/// heap-growth frame must carry) — a real double-mapped-frame /
/// wild-cross-write would show up here directly, distinct from every
/// other diagnostic this hunt has tried, which only ever inspect the
/// corrupted bytes themselves, never the frame's OWNERSHIP metadata.
///
/// Resolves addresses inside the HHDM-mapped PMM-growth heap directly
/// (`addr >= hhdm_offset` AND the resulting PFN is within this system's
/// actual managed range) — the `addr >= hhdm_offset` check alone is NOT
/// sufficient to distinguish that from a kernel-image VA (e.g.
/// `0xffffffff8...`), which can be numerically >= a small `hhdm_offset`
/// and produce a PFN wildly beyond the system's real page count, so this
/// is checked explicitly against `Pmm::pfn_max()` (first caught live:
/// B1322's initial version misreported a static-heap VA this way).
///
/// For every other address (the static BSS heap and general kernel-image
/// VAs), falls back to a live page-table walk (`pt_walker::translate_4k`)
/// to find the actual backing physical frame, then checks whether THAT
/// frame is inside PMM's `Usable`-sized `PageMeta` array. A hit there
/// would mean a kernel-image/static-heap VA is backed by a frame the
/// buddy allocator itself can hand out — i.e. an actual double-mapped
/// physical frame, the smoking-gun shape B1322 was built to catch. A miss
/// (the overwhelmingly expected case: the static heap's BSS pages are
/// firmware/bootloader-reserved, never `Usable`, never PMM-tracked) still
/// reports the resolved PA — useful on its own to positively rule OUT the
/// double-mapped-frame theory for this class of victim, rather than
/// leaving it merely unresolved.
/// # C: O(1) HHDM fast path; O(4) worst case (one page-table walk)
#[cfg(all(target_os = "oxide-kernel", any(feature = "debug-heappoison", feature = "debug-dealloc-diag")))]
pub fn corruption_probe(addr: u64) {
    let hhdm = crate::user_as::hhdm_offset();
    let pfn_max = setup::pmm_static().map(|p| p.pfn_max());
    let in_hhdm_range = hhdm != 0 && addr >= hhdm
        && pfn_max.is_some_and(|max| (addr - hhdm) / hal::PAGE_SIZE_BYTES < max);
    let pa = if in_hhdm_range {
        Some(addr - hhdm)
    } else {
        // translate_at_va (not translate_4k) because the kernel image /
        // static heap region is 2 MiB-block mapped, not 4 KiB-paged.
        // corruption_probe runs from kalloc's own validate/panic path.
        // SAFETY: a single live CPU and no concurrent AS teardown, so the
        // active root is stable for the walk and HHDM covers every
        // page-table page the walker dereferences.
        #[cfg(target_arch = "x86_64")]
        let tr = unsafe { hal::pt_walker::translate_at_va::<hal_x86_64::vmm::PtWalkerX86>(addr, hhdm) };
        // SAFETY: same stable-root and HHDM-coverage argument as the x86_64
        // arm above; only the walker type differs.
        #[cfg(target_arch = "aarch64")]
        let tr = unsafe { hal::pt_walker::translate_at_va::<hal_aarch64::vmm::PtWalkerArm>(addr, hhdm) };
        tr.map(|(pa, _leaf, _level)| pa)
    };
    let Some(pa) = pa else {
        klog::write_primary_raw(b"[KALLOC] corruption-probe addr=");
        klog::write_primary_hex_u64(addr);
        klog::write_primary_raw(b" unresolved (not mapped in the live page table)\n");
        return;
    };
    let pfn = hal::Pfn(pa / hal::PAGE_SIZE_BYTES);
    let Some(meta) = setup::page_meta() else {
        klog::write_primary_raw(b"[KALLOC] corruption-probe addr=");
        klog::write_primary_hex_u64(addr);
        klog::write_primary_raw(b" pa=");
        klog::write_primary_hex_u64(pa);
        klog::write_primary_raw(b" page-meta-unavailable\n");
        return;
    };
    let Some(page) = meta.get(pfn) else {
        klog::write_primary_raw(b"[KALLOC] corruption-probe addr=");
        klog::write_primary_hex_u64(addr);
        klog::write_primary_raw(b" pa=");
        klog::write_primary_hex_u64(pa);
        klog::write_primary_raw(b" out-of-range\n");
        return;
    };
    let refcount = page.refcount.load(Ordering::Acquire);
    let mapcount = page.mapcount.load(Ordering::Acquire);
    let flags = page.flags.load(Ordering::Acquire);
    // MANAGED (stamped at boot for every PFN actually seeded into the
    // buddy, `setup/boot_init.rs`) is the only reliable "PMM could hand
    // this frame to someone else" signal -- `meta.get(pfn).is_some()`
    // alone is not: `PageMeta::new()` zero-inits every slot in
    // `[0, pfn_max)` unconditionally, so a deliberately-excluded
    // kernel-image/reserved hole reads identically to a real free frame
    // without this bit.
    if flags & PageFlags::MANAGED.bits() == 0 {
        klog::write_primary_raw(b"[KALLOC] corruption-probe addr=");
        klog::write_primary_hex_u64(addr);
        klog::write_primary_raw(b" pa=");
        klog::write_primary_hex_u64(pa);
        // B1345: mapcount>0 on a reserved kernel-image frame = it is ALSO mapped
        // into some address space (the double-map / wild-cross-write path — e.g.
        // a userspace mapping of a kernel frame). mapcount==0 => a pure stale
        // KERNEL-pointer write (no foreign mapping reaches this frame).
        klog::write_primary_raw(b" refcount=");
        klog::write_primary_dec_u64(refcount as u64);
        klog::write_primary_raw(b" mapcount=");
        klog::write_primary_dec_u64(mapcount as u64);
        klog::write_primary_raw(b" not-pmm-managed (kernel-image/reserved frame, never seeded into the buddy)\n");
        return;
    }
    klog::write_primary_raw(b"[KALLOC] corruption-probe addr=");
    klog::write_primary_hex_u64(addr);
    klog::write_primary_raw(b" pfn=");
    klog::write_primary_hex_u64(pfn.0);
    klog::write_primary_raw(b" refcount=");
    klog::write_primary_dec_u64(refcount as u64);
    klog::write_primary_raw(b" mapcount=");
    klog::write_primary_dec_u64(mapcount as u64);
    klog::write_primary_raw(b" flags=");
    klog::write_primary_hex_u64(flags as u64);
    klog::write_primary_raw(b" kheap=");
    klog::write_primary_dec_u64((flags & PageFlags::KHEAP.bits()) as u64);
    klog::write_primary_raw(b" WARNING-buddy-managed-frame-backing-kernel-image-VA\n");
}

/// `kalloc::WatchpointArmFn` callback (`debug-hw-watchpoint`): arm an x86_64
/// hardware WRITE watchpoint (DR0/DR1) over the 16 bytes of the just-freed
/// HoleHdr at `addr`. kalloc has no HAL dep, so this bridge lives here and is
/// wired via `kalloc::set_watchpoint_hook`. A stray kernel write to the freed
/// node then raises #DB, caught by hal-x86_64's in-kernel watchpoint handler
/// which prints the writer's rip. x86_64-only (aarch64 debug-register ABI
/// differs; out of scope for this diagnostic pass). # C: O(1)
#[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64", feature = "debug-hw-watchpoint"))]
pub fn watchpoint_arm(addr: u64) {
    // SAFETY: `addr` is a HoleHdr base (8-aligned, MIN_HOLE_ALIGN); arming
    // DR0/DR1/DR7 is privileged and legal at CPL=0. Called from kalloc's
    // dealloc path with IRQs already masked (the alloc op is IRQ-atomic), so
    // this CPU is the sole debug-register writer for the duration.
    unsafe { hal_x86_64::arm_hole_watchpoint(addr); }
}

/// `kalloc::WatchpointDisarmFn` callback: clear DR7's watchpoint bits when
/// `alloc()` legitimately reclaims the watched block. # C: O(1)
#[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64", feature = "debug-hw-watchpoint"))]
pub fn watchpoint_disarm() {
    // SAFETY: clearing DR7 is privileged and legal at CPL=0; called from
    // kalloc's alloc path with IRQs already masked, same invariant as arm.
    unsafe { hal_x86_64::disarm_hole_watchpoint(); }
}

/// Map `BootMemKind` to a short ASCII tag for memmap dumps.
#[cfg(feature = "debug-pmm")]
fn kind_tag(k: boot_info::BootMemKind) -> &'static [u8] {
    use boot_info::BootMemKind::*;
    match k {
        Usable => b"USABLE", Reserved => b"RESV  ", AcpiReclaim => b"ACPI-R",
        AcpiNvs => b"ACPI-N", BadMem => b"BAD   ", BootloaderUsed => b"BL-USE",
        KernelImage => b"KERNEL", Initramfs => b"INITRD",
    }
}

/// Emit one line per memmap region + totals. Cheap O(N) at boot.
/// # C: O(N regions)
#[cfg(feature = "debug-pmm")]
pub fn log_memmap(regions: &[boot_info::BootMemRegion]) {
    use boot_info::BootMemKind;
    let (mut usable, mut reserved, mut bootloader): (u64, u64, u64) = (0, 0, 0);
    for r in regions {
        klog::write_raw(b"[INFO]    "); klog::write_raw(kind_tag(r.kind));
        klog::write_raw(b" base="); klog::write_hex_u64(r.base_pa);
        klog::write_raw(b" len="); klog::write_hex_u64(r.len); klog::write_raw(b"\n");
        match r.kind {
            BootMemKind::Usable => usable = usable.saturating_add(r.len),
            BootMemKind::BootloaderUsed => bootloader = bootloader.saturating_add(r.len),
            _ => reserved = reserved.saturating_add(r.len),
        }
    }
    klog::write_raw(b"[INFO]    memmap totals: ");
    klog::write_dec_u64(usable / MIB as u64); klog::write_raw(b" MiB usable, ");
    klog::write_dec_u64(bootloader / MIB as u64); klog::write_raw(b" MiB bootloader-reclaim, ");
    klog::write_dec_u64(reserved / MIB as u64); klog::write_raw(b" MiB reserved\n");
}

#[cfg(test)]
mod tests;
