use super::*;

/// Opt-in (`debug-fwm`) free-while-mapped backstop for AS teardown. If a leaf
/// frame with refcount<=1 (the dec below would FREE it) is still mapped by a
/// PEER address space, its refcount was under-counted (a map-time inc_ref that
/// never ran; the frame's own mapcount is 0 too, so the cheap same-frame guard
/// in `release_frame_on_zero` can't see it — only a scan of other ASes can).
/// Repair the counts so the dec lands above zero and the frame SURVIVES until
/// its true last mapper drops, and log the under-count so the missing inc_ref
/// can be root-caused. DIAG ONLY: the scan is one 4-level PT walk per live AS
/// per at-risk leaf — an O(pages·ASes) exit cost — so it is gated off by
/// default. The always-on never-free-a-mapped-page invariant is the cheap
/// own-mapcount check in `release_frame_on_zero`.
/// # C: O(live_ASes) page-table walks
#[cfg(feature = "debug-fwm")]
fn fwm_teardown_backstop(va: u64, pa: u64, root_pa: u64, hhdm: u64) {
    let rc = crate::setup::frame_refcount(pa);
    if rc <= 1 {
        let peers = crate::setup::fwm_peer_maps(va, pa, root_pa, hhdm);
        if peers > 0 {
            klog::write_raw(b"[FWM-REPAIR] under-counted frame still mapped by peer: va=");
            klog::write_hex_u64(va);
            klog::write_raw(b" pa=");     klog::write_hex_u64(pa);
            klog::write_raw(b" rc=");     klog::write_dec_u64(rc as u64);
            klog::write_raw(b" peers=");  klog::write_dec_u64(peers as u64);
            klog::write_raw(b" exiting_root="); klog::write_hex_u64(root_pa);
            klog::write_raw(b" -> counts repaired to "); klog::write_dec_u64((peers + 1) as u64);
            klog::write_raw(b"\n");
            // SAFETY: fwm_peer_maps just proved `peers` other ASes map `pa`.
            unsafe { crate::setup::repair_frame_counts(pa, (peers + 1) as u32); }
        }
    }
}

#[cfg(target_arch = "x86_64")]
type Walker = hal_x86_64::vmm::PtWalkerX86;
#[cfg(target_arch = "aarch64")]
type Walker = hal_aarch64::vmm::PtWalkerArm;

enum UserTree<'a> {
    Unpublished(u64),
    Live(&'a AddressSpace),
}

/// Reclaim a failed constructor's user subtrees. The unpublished-root guard
/// separately owns and releases the top-level frame.
/// # Safety
/// This root must never have been active or reachable by another walker.
/// # C: O(populated page table entries)
pub unsafe extern "C" fn free_unpublished_root(root_pa: u64) {
    // SAFETY: construction retains exclusive ownership of these inactive tables.
    unsafe { release_user_tables(UserTree::Unpublished(root_pa)); }
}

/// Remove user mappings from a last-user mm, including lazy CPU residents.
/// # Safety
/// The VMA tree must have been detached, and the caller must retain the root.
/// # Ctx: process
/// # C: O(user root slots + populated page table entries)
pub unsafe fn exit_mmap(mm: &AddressSpace) {
    // SAFETY: finish_mmput drained VMA publication and retains the mm while
    // release_user_tables disconnects the subtrees from the hardware root.
    unsafe { release_user_tables(UserTree::Live(mm)); }
}

unsafe fn release_user_tables(tree: UserTree<'_>) {
    let root_pa = match tree { UserTree::Unpublished(pa) => pa, UserTree::Live(mm) => mm.root_pa() };
    let hhdm = HHDM_OFFSET.load(Ordering::Acquire);
    #[cfg(all(target_arch = "aarch64", feature = "debug-arm-mprotect"))]
    crate::arm_mprotect_trace::checkpoint(root_pa);
    #[cfg(feature = "debug-atexit")]
    crate::setup::set_dec_ctx(root_pa);
    let mut free_leaf = |_va: u64, pa: u64, size: hal::PageSize| {
        // A block leaf names a huge page, whose home is the hugetlb pool: the
        // ordinary release would hand pool memory to the buddy allocator and
        // silently shrink the pool an operator sized. A private COW copy held
        // only by this mapping goes back to the pool here; a file's page is
        // still held by the file and merely loses one reference.
        if let Some(huge) = crate::hugetlb::HugePageSize::from_leaf(size) {
            crate::hugetlb::huge_frame_dec_and_maybe_release(huge, pa);
            return;
        }
        // Opt-in free-while-mapped backstop (debug-fwm); the always-on invariant
        // is the cheap own-mapcount check in release_frame_on_zero.
        #[cfg(feature = "debug-fwm")]
        fwm_teardown_backstop(_va, pa, root_pa, hhdm);
        // SAFETY: `pa` was a leaf reachable from this AS's PT; the rmap-aware
        // release keeps a fork-shared frame's anon-vma edge until its final PTE.
        unsafe { crate::setup::rmap_aware_dec_and_maybe_free(pa); }
    };
    // A swapped leaf owns no RAM frame, but it still owns one canonical swap
    // reference and its memcg charge.  AS teardown is the final PTE zap path.
    let mut free_swap = |_va: u64, entry: hal::pt_walker::SwapEntry| {
        vmm::swap_pte_teardown(root_pa);
        let _ = crate::swap::free_page(entry);
    };
    // A migration marker owns neither a RAM PTE reference nor a swap-slot
    // reference.  It only participates in its in-flight transaction; report
    // teardown so that transaction can finish once all markers are gone.
    let mut free_migration = |_va: u64, entry: hal::pt_walker::MigrationEntry| {
        if let Some(pa) = vmm::migration_drop_marker_mapping(entry) {
            // SAFETY: AS teardown removes exactly the PTE represented by this marker.
            unsafe { crate::setup::rmap_aware_dec_and_maybe_free(pa); }
        }
    };
    let mut free_table = |pa: u64| {
        // SAFETY: PT tables are always private to this AS; free directly.
        unsafe { crate::setup::free_one_frame(pa); }
    };
    // SAFETY: the constructor owns an inactive root. For a live mm the PT
    // lock excludes writers, and flush_user_mm completes invalidation on all
    // potentially resident CPUs before any release callback runs.
    unsafe {
        match tree {
            UserTree::Unpublished(_) => hal::pt_walker::free_user_tree_leafmap::<Walker, _, _, _, _>(
                root_pa, hhdm, &mut free_leaf, &mut free_swap, &mut free_migration, &mut free_table),
            UserTree::Live(mm) => hal::pt_walker::retire_user_tree::<Walker, _>(
                root_pa, hhdm, || mm.lock_page_table(), || super::tlb::flush_user_mm(mm),
                &mut free_leaf, &mut free_swap, &mut free_migration, &mut free_table),
        }
    }
    #[cfg(feature = "debug-atexit")]
    crate::setup::set_dec_ctx(0);
}

/// Final structural release after every task user and lazy-TLB/observer pin is
/// gone. Last-user teardown already removed every user leaf and subordinate
/// table, so this atomic-safe half owns only the private root frame.
/// # Ctx: any
/// # Sleeps: no
/// # C: O(1)
pub unsafe extern "C" fn mmdrop(root_pa: u64) {
    // SAFETY: the kernel can inspect this CPU's user translation root. A
    // loaded root must retain a structural reference until after deactivation.
    let active = unsafe { <Walker as hal::pt_walker::PtWalker>::read_pt_base(0) };
    hal::kassert!(active != root_pa, "mmdrop attempted to release active root");
    // SAFETY: the final AddressSpace Arc is gone and exit_mmap completed, so
    // no CPU, PTE walker, or observer can retain this private root.
    unsafe { crate::setup::free_one_frame(root_pa); }
}

/// Install the last-user `exit_mmap` and final structural `mmdrop` owners on
/// a freshly-built address space.
/// Boot-anchor + hosted-test code paths SHOULD NOT call this — their
/// roots are either fake (test) or shared kernel state (boot).
/// # C: O(1)
pub fn install_teardown(as_: &Arc<AddressSpace>) {
    as_.set_lifecycle(exit_mmap, mmdrop);
}

/// Translate Linux `PROT_*` bits (per `15§6.2`) to `VmaProt`.
/// # C: O(1)
pub fn prot_from_linux(prot: u64) -> VmaProt {
    let mut p = VmaProt::empty();
    if prot & 0x1 != 0 { p |= VmaProt::READ;  }
    if prot & 0x2 != 0 { p |= VmaProt::WRITE; }
    if prot & 0x4 != 0 { p |= VmaProt::EXEC;  }
    p
}

/// Decode an x86_64 `#PF` error code into a `FaultKind` per Intel
/// SDM Vol. 3 §6.15 / `11§5`. Returns `None` if the fault is not
/// from a user-half VA (kernel-mode fault on user-space data — not
/// a demand-page case here).
/// # C: O(1)
#[cfg(target_arch = "x86_64")]
pub fn classify_x86_pf(err: u64, cr2: u64) -> Option<FaultKind> {
    if cr2 >= USER_VA_END {
        return None;
    }
    // err bit 0 (P): 1 = protection, 0 = not-present.
    // err bit 1 (W): 1 = write, 0 = read.
    // err bit 4 (I): 1 = instruction fetch (exec attempt).
    let access = if err & 0x10 != 0 {
        FaultAccess::Exec
    } else if err & 0x02 != 0 {
        FaultAccess::Write
    } else {
        FaultAccess::Read
    };
    if err & 0x01 == 0 {
        Some(FaultKind::NotPresent { access })
    } else {
        Some(FaultKind::Protection { access })
    }
}

/// Decode an aarch64 ESR for a sync-from-lower-EL data/instruction
/// abort into a `FaultKind` per ARM ARM D13.2.40 / `11§5`. Returns
/// `None` if the fault wasn't from EL0 user space.
/// # C: O(1)
#[cfg(target_arch = "aarch64")]
pub fn classify_arm_abort(esr: u64, far: u64) -> Option<FaultKind> {
    if far >= USER_VA_END {
        return None;
    }
    let ec = (esr >> 26) & 0x3F;
    // EC = 0x24 data-abort-lower-el; 0x20 insn-abort-lower-el.
    // EC = 0x25 data-abort-same-el; 0x21 insn-abort-same-el.
    // Same-EL aborts arrive when the kernel reads/writes a user VA
    // (e.g. write(2) copies user buffer); demand-paging applies the
    // same way as lower-EL aborts.
    let access = match ec {
        0x20 | 0x21 => FaultAccess::Exec,
        0x24 | 0x25 => {
            // ISS bit 6 = WnR: 0=read, 1=write.
            const WNR: u64 = 1 << 6;
            const CACHE_MAINT: u64 = 1 << 8;
            if esr & (WNR | CACHE_MAINT) == WNR { FaultAccess::Write } else { FaultAccess::Read }
        }
        _ => return None,
    };
    // DFSC (ISS bits 5..0): Linux's arm64 fault table sends translation,
    // access-flag, and permission faults to the VM fault path. External
    // aborts, ECC/parity, alignment, and reserved syndromes bypass it and
    // retain their architecture-specific signal result.
    let dfsc = esr & 0x3F;
    match dfsc {
        0x04..=0x07 => Some(FaultKind::NotPresent { access }),
        0x08..=0x0f => Some(FaultKind::Protection { access }),
        _ => None,
    }
}
