use core::ptr;

use super::{level_span_bytes, PtWalker, SwapEntry, L0_SHIFT, L1_SHIFT, L2_SHIFT, L3_SHIFT, TABLE_IDX_MASK};

mod tree;
pub use tree::{free_user_tree, free_user_tree_leafmap, retire_user_tree, walk_user_swap_entries_at_root};

/// A zero leaf slot is architecturally absent on both supported walkers.
const EMPTY_PTE: u64 = 0;


/// Clear `expected` only when it remains the swap PTE at `va`.  The checked
/// transition makes zapping race-safe against swap-in and preserves the slot
/// reference until no page table can reach it.
///
/// # SAFETY: caller holds the owning address space PTE lock; `root_pa` is live
/// and HHDM covers every traversed table page.
/// # C: O(walk depth)
pub unsafe fn clear_swap_4k_at_root<W: PtWalker>(
    root_pa: u64, va: u64, expected: SwapEntry, hhdm_offset: u64,
) -> bool {
    let i_l0 = ((va >> L0_SHIFT) & TABLE_IDX_MASK) as usize;
    let i_l1 = ((va >> L1_SHIFT) & TABLE_IDX_MASK) as usize;
    let i_l2 = ((va >> L2_SHIFT) & TABLE_IDX_MASK) as usize;
    let i_l3 = ((va >> L3_SHIFT) & TABLE_IDX_MASK) as usize;
    // SAFETY: caller serializes the leaf slot and HHDM maps the page tables.
    unsafe {
        let l0 = (hhdm_offset.wrapping_add(root_pa)) as *const u64;
        let e0 = ptr::read_volatile(l0.add(i_l0));
        if !W::is_valid(e0) || W::is_huge_or_block(e0) { return false; }
        let l1 = (hhdm_offset.wrapping_add(e0 & W::PHYS_MASK)) as *const u64;
        let e1 = ptr::read_volatile(l1.add(i_l1));
        if !W::is_valid(e1) || W::is_huge_or_block(e1) { return false; }
        let l2 = (hhdm_offset.wrapping_add(e1 & W::PHYS_MASK)) as *const u64;
        let e2 = ptr::read_volatile(l2.add(i_l2));
        if !W::is_valid(e2) || W::is_huge_or_block(e2) { return false; }
        let l3 = (hhdm_offset.wrapping_add(e2 & W::PHYS_MASK)) as *mut u64;
        let slot = l3.add(i_l3);
        // Compared by DECODED identity, not by raw word: a swap leaf may carry
        // userfaultfd write-protect state alongside its slot reference, and a
        // raw comparison would refuse to clear exactly the protected entries —
        // leaking their slots for the life of the mapping.
        if W::unpack_swap_entry(ptr::read_volatile(slot)) != Some(expected) { return false; }
        ptr::write_volatile(slot, EMPTY_PTE);
        true
    }
}



/// Tear down a leaf at `va` regardless of size. Walks live tables,
/// stops at the first leaf encountered (4 KiB page or huge block),
/// zeroes its slot, and locally flushes the TLB. Returns the
/// `(torn_leaf, leaf_level)` on success or `None` if no leaf is
/// present.
///
/// # SAFETY: caller asserts (a) HHDM covers page-table memory,
/// (b) `va` exclusively owned (no concurrent walker/use), (c)
/// caller will perform any cross-CPU TLB shootdown beyond the
/// local invalidate this function does.
/// # C: O(walk depth) = O(4)
/// # Ctx: pre-init or under PT-write lock.
pub unsafe fn unmap_at_va<W: PtWalker>(va: u64, hhdm_offset: u64) -> Option<(u64, u8)> {
    // SAFETY: the caller owns the active tree, including its local invalidation.
    unsafe {
        let root = W::read_pt_base(va);
        let removed = take_leaf_if::<W>(root, va, hhdm_offset, |entry, _| W::is_valid(entry))?;
        W::flush_va(va);
        Some(removed)
    }
}

/// Take a present block/page or an accepted software leaf from an explicit root.
/// Validation and removal share one walk, and the caller owns TLB completion.
/// # Safety
/// The target page-table lock stabilizes the tree and HHDM covers its tables.
/// The predicate must accept only leaf encodings the caller can retire.
/// # C: O(walk depth)
pub unsafe fn take_leaf_if<W: PtWalker>(
    root: u64, va: u64, hhdm_offset: u64, accept: impl Fn(u64, u8) -> bool,
) -> Option<(u64, u8)> {
    let mut table_pa = root;
    for (level, shift) in [L0_SHIFT, L1_SHIFT, L2_SHIFT, L3_SHIFT].into_iter().enumerate() {
        let index = ((va >> shift) & TABLE_IDX_MASK) as usize;
        // SAFETY: the caller holds the target tree stable for the entire walk.
        unsafe {
            let slot = (hhdm_offset.wrapping_add(table_pa) as *mut u64).add(index);
            let entry = ptr::read_volatile(slot);
            if level == 3 || (level != 0 && W::is_valid(entry) && W::is_huge_or_block(entry)) {
                if entry == 0 || !accept(entry, level as u8) { return None; }
                ptr::write_volatile(slot, 0);
                return Some((entry, level as u8));
            }
            if !W::is_valid(entry) || W::is_huge_or_block(entry) { return None; }
            table_pa = entry & W::PHYS_MASK;
        }
    }
    None
}

/// Result of one range-aware teardown step. `next_va` skips the complete
/// extent covered by the first absent page-table descriptor, matching Linux's
/// `zap_pud_range`/`zap_pmd_range` descent instead of retrying every 4 KiB VA.
pub struct TakeLeafStep {
    pub next_va: u64,
    pub removed: Option<(u64, u8)>,
}

#[inline]
fn range_step_end(va: u64, end: u64, level: u8) -> u64 {
    if end - va <= 1 << L3_SHIFT { return end; }
    let span = level_span_bytes(level);
    end.min((va & !(span - 1)).saturating_add(span))
}

/// Take the leaf at `va`, or skip to the end of the first absent subtree.
/// `end` bounds the returned cursor and must be greater than `va`.
/// # Safety
/// The target page-table lock stabilizes the live root, and HHDM covers every
/// table reached by the walk. The predicate accepts only retireable leaves.
/// # C: O(page-table depth); one call may skip up to an absent L0 extent
pub unsafe fn take_leaf_step_if<W: PtWalker>(
    root: u64, va: u64, end: u64, hhdm_offset: u64, accept: impl Fn(u64, u8) -> bool,
) -> TakeLeafStep {
    debug_assert!(va < end);
    let mut table_pa = root;
    for (level, shift) in [L0_SHIFT, L1_SHIFT, L2_SHIFT, L3_SHIFT].into_iter().enumerate() {
        let index = ((va >> shift) & TABLE_IDX_MASK) as usize;
        // SAFETY: the caller holds the target tree stable for the entire walk.
        unsafe {
            let slot = (hhdm_offset.wrapping_add(table_pa) as *mut u64).add(index);
            let entry = ptr::read_volatile(slot);
            if level == 3 || (level != 0 && W::is_valid(entry) && W::is_huge_or_block(entry)) {
                let next_va = range_step_end(va, end, level as u8);
                if entry == 0 || !accept(entry, level as u8) {
                    return TakeLeafStep { next_va, removed: None };
                }
                ptr::write_volatile(slot, 0);
                return TakeLeafStep { next_va, removed: Some((entry, level as u8)) };
            }
            if !W::is_valid(entry) || W::is_huge_or_block(entry) {
                return TakeLeafStep { next_va: range_step_end(va, end, level as u8), removed: None };
            }
            table_pa = entry & W::PHYS_MASK;
        }
    }
    unreachable!()
}

/// Tear down a 4 KiB leaf at `va` in the tree rooted at the
/// caller-supplied `root_pa` (not the active CR3/TTBR). Mirror of
/// `unmap_4k` for a FOREIGN address space (process_madvise
/// MADV_DONTNEED/FREE targeting another task). Zeroes the leaf slot
/// and returns the leaf's PHYSICAL address (`leaf & PHYS_MASK`, flag
/// bits stripped); `None` if not present or a non-bottom-level entry
/// blocks the walk. Does NOT flush any TLB —
/// `root_pa` is a non-active root; the target's TLB is flushed on its
/// next CR3/TTBR reload (UP: the foreign task is not concurrently
/// executing).
///
/// # SAFETY: caller asserts (a) HHDM covers page-table memory, (b)
/// `root_pa` is a valid 4 KiB-aligned root of a live AS the caller
/// keeps alive (Arc) and that is NOT active on this CPU, (c) `va` in
/// that AS is exclusively owned for the duration (UP + preempt-off,
/// target not running).
/// # C: O(walk depth) = O(4)
/// # Ctx: UP single-CPU, target not scheduled.
pub unsafe fn unmap_4k_at_root<W: PtWalker>(root_pa: u64, va: u64, hhdm_offset: u64) -> Option<u64> {
    // SAFETY: the caller stabilizes this root and owns invalidation.
    unsafe { take_leaf_if::<W>(root_pa, va, hhdm_offset, |entry, level| level == 3 && W::is_valid(entry)) }
        .map(|(entry, _)| entry & W::PHYS_MASK)
}

/// Replace a present 4 KiB leaf with an architecture-encoded non-present swap
/// entry. Returns the displaced raw leaf so the caller can account its frame;
/// does not invalidate a TLB because `root_pa` is foreign to the caller.
///
/// # SAFETY: `root_pa` is a live, non-active AS root; its PTE lock is held;
/// HHDM covers its tables; the target VA is a 4 KiB present leaf.
/// # C: O(walk depth)
pub unsafe fn replace_present_4k_with_swap_at_root<W: PtWalker>(
    root_pa: u64, va: u64, entry: SwapEntry, hhdm_offset: u64,
) -> Option<u64> {
    let i_l0 = ((va >> L0_SHIFT) & TABLE_IDX_MASK) as usize;
    let i_l1 = ((va >> L1_SHIFT) & TABLE_IDX_MASK) as usize;
    let i_l2 = ((va >> L2_SHIFT) & TABLE_IDX_MASK) as usize;
    let i_l3 = ((va >> L3_SHIFT) & TABLE_IDX_MASK) as usize;
    // SAFETY: caller supplies an exclusive live root and an HHDM mapping of every table.
    unsafe {
        let l0 = (hhdm_offset.wrapping_add(root_pa)) as *const u64;
        let e0 = ptr::read_volatile(l0.add(i_l0));
        if !W::is_valid(e0) || W::is_huge_or_block(e0) { return None; }
        let l1 = (hhdm_offset.wrapping_add(e0 & W::PHYS_MASK)) as *const u64;
        let e1 = ptr::read_volatile(l1.add(i_l1));
        if !W::is_valid(e1) || W::is_huge_or_block(e1) { return None; }
        let l2 = (hhdm_offset.wrapping_add(e1 & W::PHYS_MASK)) as *const u64;
        let e2 = ptr::read_volatile(l2.add(i_l2));
        if !W::is_valid(e2) || W::is_huge_or_block(e2) { return None; }
        let l3 = (hhdm_offset.wrapping_add(e2 & W::PHYS_MASK)) as *mut u64;
        let slot = l3.add(i_l3);
        let leaf = ptr::read_volatile(slot);
        if !W::is_valid(leaf) { return None; }
        ptr::write_volatile(slot, carry_uffd_wp_out::<W>(leaf, W::pack_swap_entry(entry)));
        Some(leaf)
    }
}

/// A page leaving memory takes its userfaultfd write-protect barrier with it:
/// the state moves from the departing leaf's permissions into the non-present
/// entry that replaces it. Without this the eviction disarms the barrier, and
/// the write it existed to catch happens unobserved once the page returns.
/// # C: O(1)
fn carry_uffd_wp_out<W: PtWalker>(old_leaf: u64, nonpresent: u64) -> u64 {
    if W::leaf_is_uffd_wp(old_leaf) { W::nonpresent_set_uffd_wp(nonpresent) } else { nonpresent }
}

/// The inverse: a page coming back is installed already protected, in the one
/// store that publishes it, so it is never briefly writable.
/// # C: O(1)
fn carry_uffd_wp_in<W: PtWalker>(old_nonpresent: u64, flags: crate::PageFlags) -> crate::PageFlags {
    if W::nonpresent_is_uffd_wp(old_nonpresent) { flags | crate::PageFlags::UFFD_WP } else { flags }
}

/// Replace a present 4 KiB leaf only if it still maps `expected_pa`. The
/// physical-address comparison closes the rmap-walk-to-PTE-rewrite race: a
/// stale page-out visit cannot replace a subsequently remapped leaf.
/// Does not invalidate a TLB; the caller owns the address-space shootdown.
///
/// # SAFETY: `root_pa` is live; its PTE lock is held; HHDM covers its tables;
/// and `expected_pa` is page-aligned.
/// # C: O(walk depth)
pub unsafe fn replace_present_4k_with_swap_if_pa_at_root<W: PtWalker>(
    root_pa: u64, va: u64, expected_pa: u64, entry: SwapEntry, hhdm_offset: u64,
) -> Option<u64> {
    let i_l0 = ((va >> L0_SHIFT) & TABLE_IDX_MASK) as usize;
    let i_l1 = ((va >> L1_SHIFT) & TABLE_IDX_MASK) as usize;
    let i_l2 = ((va >> L2_SHIFT) & TABLE_IDX_MASK) as usize;
    let i_l3 = ((va >> L3_SHIFT) & TABLE_IDX_MASK) as usize;
    // SAFETY: caller supplies an exclusive live root and an HHDM mapping of every table.
    unsafe {
        let l0 = (hhdm_offset.wrapping_add(root_pa)) as *const u64;
        let e0 = ptr::read_volatile(l0.add(i_l0));
        if !W::is_valid(e0) || W::is_huge_or_block(e0) { return None; }
        let l1 = (hhdm_offset.wrapping_add(e0 & W::PHYS_MASK)) as *const u64;
        let e1 = ptr::read_volatile(l1.add(i_l1));
        if !W::is_valid(e1) || W::is_huge_or_block(e1) { return None; }
        let l2 = (hhdm_offset.wrapping_add(e1 & W::PHYS_MASK)) as *const u64;
        let e2 = ptr::read_volatile(l2.add(i_l2));
        if !W::is_valid(e2) || W::is_huge_or_block(e2) { return None; }
        let l3 = (hhdm_offset.wrapping_add(e2 & W::PHYS_MASK)) as *mut u64;
        let slot = l3.add(i_l3);
        let leaf = ptr::read_volatile(slot);
        if !W::is_valid(leaf) || leaf & W::PHYS_MASK != expected_pa & W::PHYS_MASK { return None; }
        ptr::write_volatile(slot, carry_uffd_wp_out::<W>(leaf, W::pack_swap_entry(entry)));
        Some(leaf)
    }
}

/// Rewrite the flags of a present 4 KiB leaf only if it still maps
/// `expected_pa`. Page-out uses this to write-protect exactly the rmap-verified
/// source before copying it to swap; a stale visit cannot downgrade a remap.
/// Does not invalidate a TLB; the caller owns the address-space shootdown.
///
/// # SAFETY: `root_pa` is live, its PTE lock is held, HHDM covers tables, and
/// `expected_pa` is page-aligned.
/// # C: O(walk depth)
pub unsafe fn replace_present_4k_flags_if_pa_at_root<W: PtWalker>(
    root_pa: u64, va: u64, expected_pa: u64, flags: crate::PageFlags, hhdm_offset: u64,
) -> bool {
    // SAFETY: caller pins and serializes the explicit root through this operation.
    unsafe { update_present_if_pa::<W>(root_pa, va, expected_pa, hhdm_offset,
        |old| Some(super::protection::modified::<W>(old, flags))) }
}

/// Change only the hardware write permission on the expected resident page.
/// An active write monitor refuses writable restoration.
/// # SAFETY: caller holds the live mm's page-table lock, pins the root and
/// frame, and may restore writability only for a mapping it write-protected.
/// # C: O(walk depth + hardware A/D races)
pub unsafe fn set_leaf_writable_if_pa_at_root<W: PtWalker>(
    root_pa: u64, va: u64, expected_pa: u64, writable: bool, hhdm_offset: u64,
) -> bool {
    let write = W::pack_4k_leaf(0, crate::PageFlags::USER | crate::PageFlags::WRITE);
    let mask = write ^ W::leaf_wrprotect(write);
    // SAFETY: the caller serializes the target mapping and owns the write restoration.
    unsafe { update_present_if_pa::<W>(root_pa, va, expected_pa, hhdm_offset, |old| {
        if writable && W::leaf_is_uffd_wp(old) { return None; }
        Some(if writable { (old & !mask) | (write & mask) } else { W::leaf_wrprotect(old) })
    }) }
}

unsafe fn update_present_if_pa<W: PtWalker>(root_pa: u64, va: u64, expected_pa: u64,
    hhdm_offset: u64, update: impl Fn(u64) -> Option<u64>) -> bool {
    let i_l0 = ((va >> L0_SHIFT) & TABLE_IDX_MASK) as usize;
    let i_l1 = ((va >> L1_SHIFT) & TABLE_IDX_MASK) as usize;
    let i_l2 = ((va >> L2_SHIFT) & TABLE_IDX_MASK) as usize;
    let i_l3 = ((va >> L3_SHIFT) & TABLE_IDX_MASK) as usize;
    // SAFETY: caller pins the root and serializes its leaf mutation with the PTE lock.
    unsafe {
        let l0 = (hhdm_offset.wrapping_add(root_pa)) as *const u64;
        let e0 = ptr::read_volatile(l0.add(i_l0));
        if !W::is_valid(e0) || W::is_huge_or_block(e0) { return false; }
        let l1 = (hhdm_offset.wrapping_add(e0 & W::PHYS_MASK)) as *const u64;
        let e1 = ptr::read_volatile(l1.add(i_l1));
        if !W::is_valid(e1) || W::is_huge_or_block(e1) { return false; }
        let l2 = (hhdm_offset.wrapping_add(e1 & W::PHYS_MASK)) as *const u64;
        let e2 = ptr::read_volatile(l2.add(i_l2));
        if !W::is_valid(e2) || W::is_huge_or_block(e2) { return false; }
        let l3 = (hhdm_offset.wrapping_add(e2 & W::PHYS_MASK)) as *mut u64;
        let slot = l3.add(i_l3);
        let slot = &*slot.cast::<core::sync::atomic::AtomicU64>();
        let mut leaf = slot.load(core::sync::atomic::Ordering::Acquire);
        loop {
            if !W::is_valid(leaf) || leaf & W::PHYS_MASK != expected_pa & W::PHYS_MASK { return false; }
            let Some(next) = update(leaf) else { return false };
            if next == leaf { return true; }
            match slot.compare_exchange_weak(leaf, next, core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire) {
                Ok(_) => return true, Err(actual) => leaf = actual,
            }
        }
    }
}

/// Replace exactly `expected` non-present swap leaf at `va` with a present
/// 4 KiB leaf. Returns `true` only when the leaf still encoded `expected`.
/// The checked compare prevents a delayed swap fault from replacing a mapping
/// installed by a concurrent fault, unmap, or remap operation.
///
/// # SAFETY: `root_pa` is the active, live AS root; its PTE lock is held;
/// HHDM covers its tables; and the caller performs any required cross-CPU TLB
/// shootdown after this local invalidation.
/// # C: O(walk depth)
pub unsafe fn replace_swap_4k_with_present_at_root<W: PtWalker>(
    root_pa: u64, va: u64, expected: SwapEntry, pa: u64,
    flags: crate::PageFlags, hhdm_offset: u64,
) -> bool {
    let i_l0 = ((va >> L0_SHIFT) & TABLE_IDX_MASK) as usize;
    let i_l1 = ((va >> L1_SHIFT) & TABLE_IDX_MASK) as usize;
    let i_l2 = ((va >> L2_SHIFT) & TABLE_IDX_MASK) as usize;
    let i_l3 = ((va >> L3_SHIFT) & TABLE_IDX_MASK) as usize;
    // SAFETY: caller supplies an exclusive active root and an HHDM mapping of every table.
    unsafe {
        let l0 = (hhdm_offset.wrapping_add(root_pa)) as *const u64;
        let e0 = ptr::read_volatile(l0.add(i_l0));
        if !W::is_valid(e0) || W::is_huge_or_block(e0) { return false; }
        let l1 = (hhdm_offset.wrapping_add(e0 & W::PHYS_MASK)) as *const u64;
        let e1 = ptr::read_volatile(l1.add(i_l1));
        if !W::is_valid(e1) || W::is_huge_or_block(e1) { return false; }
        let l2 = (hhdm_offset.wrapping_add(e1 & W::PHYS_MASK)) as *const u64;
        let e2 = ptr::read_volatile(l2.add(i_l2));
        if !W::is_valid(e2) || W::is_huge_or_block(e2) { return false; }
        let l3 = (hhdm_offset.wrapping_add(e2 & W::PHYS_MASK)) as *mut u64;
        let slot = l3.add(i_l3);
        let old = ptr::read_volatile(slot);
        if W::unpack_swap_entry(old) != Some(expected) { return false; }
        ptr::write_volatile(slot, W::pack_4k_leaf(pa, carry_uffd_wp_in::<W>(old, flags)));
        W::flush_va(va);
        true
    }
}

/// Tear down a 4 KiB leaf at `va` if present. No-op if not mapped
/// or if a non-bottom-level entry blocks the walk. Returns the
/// torn-down leaf entry on success.
///
/// # SAFETY: caller asserts (a) HHDM covers page-table memory,
/// (b) `va` exclusively owned (no concurrent walker/use), (c)
/// caller will perform any cross-CPU TLB shootdown beyond the
/// local invalidate this function does.
/// # C: O(walk depth) = O(4)
/// # Ctx: pre-init or under PT-write lock.
pub unsafe fn unmap_4k<W: PtWalker>(va: u64, hhdm_offset: u64) -> Option<u64> {
    // SAFETY: privileged read; legal in kernel mode.
    let l0_pa = unsafe { W::read_pt_base(va) };
    let i_l0 = ((va >> L0_SHIFT) & TABLE_IDX_MASK) as usize;
    let i_l1 = ((va >> L1_SHIFT) & TABLE_IDX_MASK) as usize;
    let i_l2 = ((va >> L2_SHIFT) & TABLE_IDX_MASK) as usize;
    let i_l3 = ((va >> L3_SHIFT) & TABLE_IDX_MASK) as usize;

    // SAFETY: HHDM covers page-table memory; va owned by caller;
    // single writer per fn contract.
    unsafe {
        let l0 = (hhdm_offset.wrapping_add(l0_pa)) as *const u64;
        let e0 = ptr::read_volatile(l0.add(i_l0));
        if !W::is_valid(e0) || W::is_huge_or_block(e0) { return None; }
        let l1 = (hhdm_offset.wrapping_add(e0 & W::PHYS_MASK)) as *const u64;
        let e1 = ptr::read_volatile(l1.add(i_l1));
        if !W::is_valid(e1) || W::is_huge_or_block(e1) { return None; }
        let l2 = (hhdm_offset.wrapping_add(e1 & W::PHYS_MASK)) as *const u64;
        let e2 = ptr::read_volatile(l2.add(i_l2));
        if !W::is_valid(e2) || W::is_huge_or_block(e2) { return None; }
        let l3 = (hhdm_offset.wrapping_add(e2 & W::PHYS_MASK)) as *mut u64;
        let slot = l3.add(i_l3);
        let leaf = ptr::read_volatile(slot);
        if !W::is_valid(leaf) { return None; }
        ptr::write_volatile(slot, 0);
        W::flush_va(va);
        Some(leaf)
    }
}
