use super::*;

/// Release one mapping's reference to the frame a just-cleared leaf named.
///
/// A block leaf names a hugetlb page, whose home is the huge-page pool and not
/// the buddy allocator: dropping it through the ordinary free-on-zero path
/// would return pool memory to the buddy and silently shrink the pool an
/// operator sized. Base leaves keep the ordinary rmap-aware path.
///
/// The huge release is the same one for a shared page and for a private COW
/// copy, and it has to be: the zap walk sees a leaf, not an owner. It works
/// because the two carry different reference counts — a file's page is held by
/// the file as well as by each mapping, so dropping a mapping never takes it to
/// zero, while a private copy is held only by the mapping that owns it and goes
/// straight back to the pool.
/// # SAFETY: the leaf was cleared and invalidated on every CPU before this
/// call, so no translation can still reach the frame.
/// # C: O(1) amortised for a base page; O(log nr_hugepages) for a huge page.
pub(super) unsafe fn release_leaf_frame(pa: u64, size: hal::PageSize) {
    let Some(huge) = crate::hugetlb::HugePageSize::from_leaf(size) else {
        // SAFETY: per this function's contract; the ordinary path releases to
        // the buddy only when no address space maps the frame any more.
        unsafe { crate::setup::rmap_aware_dec_and_maybe_free(pa & PAGE_ALIGN_MASK); }
        return;
    };
    crate::hugetlb::huge_frame_dec_and_maybe_release(huge, pa & !(size.bytes() - 1));
}

/// Run `f` against the address space these zaps operate on: the running task's
/// when there is one, otherwise the global boot one — the same choice the rest
/// of this module makes for its VMA bookkeeping.
/// # C: O(1) + f
pub(super) fn with_zap_target<R>(f: impl FnOnce(&AddressSpace) -> R) -> Option<R> {
    if let Some(cur) = sched::live::current() {
        // SAFETY: running task on this CPU; preempt-off; single-mutator mm slot per 13§5; the closure only reads the VMA tree.
        if let Some(mm) = unsafe { cur.mm_ref() } { return Some(f(mm)); }
    }
    with(f)
}
