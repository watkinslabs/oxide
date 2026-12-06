use super::*;

const PAGE_MASK: u64 = hal::PAGE_SIZE_BYTES - 1;
const PAGE_ALIGN_MASK: u64 = !PAGE_MASK;
const PAGE_BYTES: u64 = hal::PAGE_SIZE_BYTES;
const PAGE_BYTES_USIZE: usize = hal::PAGE_SIZE_BYTES as usize;

#[cfg(target_arch = "x86_64")]
fn leaf_writable(leaf: u64) -> bool {
    // x86_64: PRESENT (bit 0) AND RW (bit 1) AND USER (bit 2).
    (leaf & 0b111) == 0b111
}
#[cfg(target_arch = "aarch64")]
fn leaf_writable(leaf: u64) -> bool {
    // aarch64 stage-1 EL1/EL0: AP[2:1] @ bits [7:6]; AP=01 means
    // EL0/EL1 read-write. Valid (bit 0) + page (bit 1=1 for L3
    // page descriptor) also required.
    let valid = (leaf & 0b11) == 0b11;
    let ap    = (leaf >> 6) & 0b11;
    valid && ap == 0b01
}


/// The one remote page walker: copy bounded pieces through each leaf while
/// its VMA and frame are stable. A page is followed only when the mapping
/// admits `acc` (`Vma::remote_access_permits`: raw-PFN/I/O mappings never)
/// and the leaf names an allocator-owned RAM frame (`is_normal_page`); a
/// device frame is never turned into a direct-map access. The first refused
/// or absent page ends the walk; the caller reports the bytes done.
fn with_foreign_pages(
    target: &AddressSpace, va: u64, total: usize, acc: vmm::RemoteAccess,
    mut copy: impl FnMut(*mut u8, usize, usize),
) -> usize {
    let hhdm = hhdm_offset();
    let Some(meta) = crate::setup::page_meta() else { return 0; };
    let mut done = 0;
    while done < total {
        let Some(cur) = va.checked_add(done as u64).and_then(hal::UserVirtAddr::new) else { break; };
        let offset = cur.as_u64() & PAGE_MASK;
        let count = (PAGE_BYTES_USIZE - offset as usize).min(total - done);
        let copied = target.with_mapping_pte(cur, |vma| {
            if !vma.remote_access_permits(acc) { return false; }
            // SAFETY: the mapping read guard and target page-table lock cover lookup and copy.
            let Some((pa, raw)) = (unsafe { read_foreign_leaf(target.root_pa(), cur.as_u64() & PAGE_ALIGN_MASK, hhdm) }) else {
                return false;
            };
            if !meta.is_normal_page(hal::Pfn(pa / PAGE_BYTES)) { return false; }
            if acc.write && !leaf_writable(raw) { return false; }
            copy((hhdm + pa + offset) as *mut u8, done, count);
            true
        });
        if copied != Some(true) { break; }
        done += count;
    }
    done
}

/// `force` is the debugger read right (ptrace, /proc/PID/mem): a mapping
/// without PROT_READ is still readable while it may be made readable.
/// # Safety
/// The caller may inspect the target and supplies a distinct kernel destination.
/// # C: O(pages)
pub unsafe fn read_foreign_user(target: &AddressSpace, va: u64, dst: &mut [u8], force: bool) -> usize {
    let acc = if force { vmm::RemoteAccess::FORCE_READ } else { vmm::RemoteAccess::READ };
    with_foreign_pages(target, va, dst.len(), acc, |ptr, at, n| {
        // SAFETY: this chunk is within dst and the foreign frame remains mapped throughout.
        unsafe { core::ptr::copy_nonoverlapping(ptr, dst.as_mut_ptr().add(at), n); }
    })
}

/// `force` admits a private copy-on-write mapping without PROT_WRITE; the
/// leaf itself must still be writable.
/// # Safety
/// The caller may modify the target and supplies a distinct kernel source.
/// # C: O(pages)
pub unsafe fn write_foreign_user(target: &AddressSpace, va: u64, src: &[u8], force: bool) -> usize {
    let acc = if force { vmm::RemoteAccess::FORCE_WRITE } else { vmm::RemoteAccess::WRITE };
    with_foreign_pages(target, va, src.len(), acc, |ptr, at, n| {
        // SAFETY: this chunk is within src and the leaf remains writable and pinned throughout.
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr().add(at), ptr, n); }
    })
}

/// Unmap every private and shared PTE in a truncated file-page range.
/// FileRmap supplies candidates; each leaf is revalidated under the target
/// mmap read lock and page-table lock before TLB-gather teardown. # C: O(VMAs + PTEs)
pub fn unmap_truncated_file_range(owner: &vmm::FileRmap, first: u64, end: u64) -> usize {
    let mut unmapped = 0usize;
    let _ = owner.walk_range(first, end, |target, mut va, mut page, pages| {
        let mut ops = FileGatherOps {
            root_pa: target.root_pa(), hhdm: hhdm_offset(), target: &target, owner, page,
        };
        let mut gather = crate::tlb_gather::TlbGather::new(target.cpumask_full());
        for _ in 0..pages {
            ops.page = page;
            if gather.unmap_one(&mut ops, va) { unmapped += 1; }
            va += PAGE_BYTES;
            page += 1;
        }
        gather.finish(&mut ops);
    });
    unmapped
}

#[derive(Clone, Copy)]
enum FileRetired {
    Frame(u64),
    Device,
}

struct FileGatherOps<'a> {
    root_pa: u64,
    hhdm: u64,
    target: &'a AddressSpace,
    owner: &'a vmm::FileRmap,
    page: u64,
}

impl crate::tlb_gather::GatherOps<FileRetired> for FileGatherOps<'_> {
    fn tear_leaf(&mut self, va: u64) -> Option<FileRetired> {
        let uva = hal::UserVirtAddr::new(va)?;
        let mut torn = None;
        self.target.tear_file_page_if(uva, self.owner, self.page, |vma| {
            // SAFETY: target is Arc-pinned by the rmap walk, its page-table
            // lock is held by tear_file_page_if, and HHDM covers its page tables.
            let pa = unsafe {
                #[cfg(target_arch = "x86_64")]
                { hal::pt_walker::unmap_4k_at_root::<hal_x86_64::vmm::PtWalkerX86>(self.root_pa, va, self.hhdm) }
                #[cfg(target_arch = "aarch64")]
                { hal::pt_walker::unmap_4k_at_root::<hal_aarch64::vmm::PtWalkerArm>(self.root_pa, va, self.hhdm) }
                #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                { None }
            };
            torn = pa.map(|pa| if vma.owns_device_frame(va, pa) {
                FileRetired::Device
            } else {
                FileRetired::Frame(pa)
            });
            torn.is_some()
        });
        torn
    }

    fn invalidate_local(&mut self, va: u64) {
        // SAFETY: privileged removal of a stale user translation.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            { hal_x86_64::flush_local_va(va); }
            #[cfg(target_arch = "aarch64")]
            { hal_aarch64::flush_local_va(va); }
        }
    }

    fn shootdown_others(&mut self, _targets: cpu::CpuMask) {
        hal::tlb::shootdown_others_all(self.target.cpumask_full().as_words());
    }

    fn free_frame(&mut self, retired: FileRetired) {
        if let FileRetired::Frame(pa) = retired {
            // SAFETY: TlbGather completed local and remote invalidation before
            // returning this formerly-present mapping reference.
            unsafe { crate::setup::rmap_aware_dec_and_maybe_free(pa); }
        }
    }
}

#[cfg(target_arch = "x86_64")]
pub(super) unsafe fn read_foreign_leaf_pa(root_pa: u64, va_aligned: u64, hhdm: u64) -> Option<u64> {
    use hal_x86_64::vmm::PtWalkerX86;
    // SAFETY: root_pa is a valid PML4 frame; HHDM covers PT memory; reads only.
    unsafe { hal::pt_walker::translate_4k_at_root::<PtWalkerX86>(root_pa, va_aligned, hhdm).map(|(pa, _)| pa) }
}
#[cfg(target_arch = "aarch64")]
pub(super) unsafe fn read_foreign_leaf_pa(root_pa: u64, va_aligned: u64, hhdm: u64) -> Option<u64> {
    use hal_aarch64::vmm::PtWalkerArm;
    // SAFETY: root_pa is a valid L0 frame; HHDM covers PT memory; reads only.
    unsafe { hal::pt_walker::translate_4k_at_root::<PtWalkerArm>(root_pa, va_aligned, hhdm).map(|(pa, _)| pa) }
}

#[cfg(target_arch = "x86_64")]
pub(super) unsafe fn read_foreign_leaf(root_pa: u64, va_aligned: u64, hhdm: u64) -> Option<(u64, u64)> {
    use hal_x86_64::vmm::PtWalkerX86;
    // SAFETY: same as read_foreign_leaf_pa; returns leaf raw entry too.
    unsafe { hal::pt_walker::translate_4k_at_root::<PtWalkerX86>(root_pa, va_aligned, hhdm) }
}
#[cfg(target_arch = "aarch64")]
pub(super) unsafe fn read_foreign_leaf(root_pa: u64, va_aligned: u64, hhdm: u64) -> Option<(u64, u64)> {
    use hal_aarch64::vmm::PtWalkerArm;
    // SAFETY: same as read_foreign_leaf_pa; returns leaf raw entry too.
    unsafe { hal::pt_walker::translate_4k_at_root::<PtWalkerArm>(root_pa, va_aligned, hhdm) }
}

/// Pin a writable base page of the current mm for registered I/O. The caller
/// releases its non-PTE page reference after completing I/O. # C: O(fault retries)
pub fn pin_writable_user_page(mm: &AddressSpace, va: UserVirtAddr) -> Result<u64, vmm::Error> {
    super::dump_page::pin_writable(mm, va)
}

/// A4-rmap: walk every (root_pa, va) that maps the anonymous frame `pa`,
/// PTE-verified against each target AS. Linux `rmap_walk_anon`: reads
/// `page->mapping` (the AnonVma) + `page->index` (page offset within the
/// originating VMA) from `PageMeta`, enumerates the family's chain
/// edges, computes each candidate VA, and CONFIRMS the leaf actually
/// maps `pa` before yielding — chain edges can be stale (a peer unmapped
/// locally without pruning) so the PTE check is authoritative. Invokes
/// `f(root_pa, va)` per confirmed mapper and returns the count, which
/// equals `PageMeta.mapcount(pa)` once the chain is complete (the parent
/// self-edge from `AddressSpace::mmap` + child edges from
/// `fork_cow_pages`). The runtime "who maps this page" oracle for
/// migration / pageout and the COW-reuse cross-check.
/// # C: O(N_chain_edges) page-table walks
pub fn rmap_walk_anon_pa<F: FnMut(u64, u64)>(pa: u64, mut f: F) -> usize {
    rmap_walk_anon_pa_with_mm(pa, |mm, va| f(mm.root_pa(), va))
}

/// Like [`rmap_walk_anon_pa`], but retains each owning address space through
/// the callback. Page migration and swap-out require the live `Arc` in order
/// to acquire that mm's PTE lock before rewriting its leaf.
/// # C: O(N_chain_edges * page-table walk)
pub fn rmap_walk_anon_pa_with_mm<F: FnMut(&alloc::sync::Arc<vmm::AddressSpace>, u64)>(pa: u64, f: F) -> usize {
    let Some((av, index)) = crate::setup::anon_owner_and_index(pa) else { return 0; };
    walk_anon_mappers(pa, &av, index, f)
}

pub(super) fn walk_anon_mappers(pa: u64, av: &Arc<vmm::AnonVma>, index: u64,
                                mut f: impl FnMut(&Arc<AddressSpace>, u64)) -> usize {
    let hhdm = hhdm_offset();
    let target = pa & PAGE_ALIGN_MASK;
    let mut count = 0usize;
    av.walk_page(index, |mm, va| {
        let root = mm.root_pa();
        if root == 0 { return; }
        let mapped = {
            let Some(layout) = mm.try_read_reclaim_vmas() else { return; };
            let Some(uva) = UserVirtAddr::new(va) else { return; };
            let Some(vma) = layout.find_containing(uva) else { return; };
            if vma.anon_page_index(uva) != Some(index)
                || !vma.anon_vma.as_ref().is_some_and(|owner| Arc::ptr_eq(owner, av)) { return; }
            let Some(_pt) = mm.try_reclaim_pt() else { return; };
            // SAFETY: live VMA and page-table guards protect this candidate's subordinate tables.
            unsafe { read_foreign_leaf_pa(root, va & PAGE_ALIGN_MASK, hhdm) }
        };
        if mapped.map(|p| p & PAGE_ALIGN_MASK) == Some(target) {
            f(mm, va);
            count += 1;
        }
    });
    count
}
