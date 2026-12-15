//! Direct reclaim of exclusively mapped anonymous pages into canonical swap.

use super::*;

use alloc::vec::Vec;

const PAGE_BYTES: u64 = hal::PAGE_SIZE_BYTES;
const PAGE_MASK: u64 = PAGE_BYTES - 1;
const FIRST_RECLAIM_MAPPING: usize = 1;
const NO_RECLAIMED_MAPPINGS: usize = 0;

#[cfg(feature = "debug-pmm")]
static PAGEOUT_NO_SWAP: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "debug-pmm")]
static PAGEOUT_NO_ISOLATION: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "debug-pmm")]
static PAGEOUT_LOCKED: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "debug-pmm")]
static PAGEOUT_NO_MAPPING: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "debug-pmm")]
static PAGEOUT_SUCCESS_PAGES: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "debug-pmm")]
static PAGEOUT_REASON: [AtomicU64; 10] = [const { AtomicU64::new(0) }; 10];
#[cfg(feature = "debug-pmm")]
static PAGEOUT_SWAP_ERROR: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];

#[cfg(feature = "debug-pmm")]
#[inline]
fn pageout_reason(index: usize) { PAGEOUT_REASON[index].fetch_add(1, Ordering::Relaxed); }

#[cfg(feature = "debug-pmm")]
#[inline]
fn pageout_swap_error(error: &crate::swap::SwapError) {
    let index = match error {
        crate::swap::SwapError::Busy => 0,
        crate::swap::SwapError::Inval => 1,
        crate::swap::SwapError::Io => 2,
        crate::swap::SwapError::NoMem => 3,
        crate::swap::SwapError::NoSpace => 4,
        crate::swap::SwapError::NoSuchArea => 5,
    };
    PAGEOUT_SWAP_ERROR[index].fetch_add(1, Ordering::Relaxed);
}

mod window;
use window::{with_frozen_page, ReclaimPte};

/// The LRU took a non-PTE reference under its queue lock. Last unmap may
/// retire the rmap while I/O runs, but cannot recycle this physical page.
struct IsolationPin(u64);
impl Drop for IsolationPin {
    fn drop(&mut self) {
        // SAFETY: this reference was transferred from the pinned isolation path.
        unsafe { crate::setup::dec_object_ref_and_maybe_free_frame(self.0); }
    }
}

/// The running task is inside reclaim (the reference's `PF_MEMALLOC`): set
/// for the whole of one reclaim pass, so an allocation made by that pass —
/// pageout's swap and zram pages, a shrinker's bookkeeping — neither re-enters
/// reclaim nor asks for an OOM victim. Per task, so concurrent reclaimers on
/// other CPUs each make their own progress rather than waiting on this one.
pub(crate) struct ReclaimContext(&'static core::sync::atomic::AtomicBool);
impl ReclaimContext {
    /// # C: O(1)
    pub(crate) fn enter() -> Option<Self> {
        let flag = &sched::live::current()?.reclaim_active;
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).ok()?;
        Some(Self(flag))
    }
}

/// Whether the running task is inside a reclaim pass. # C: O(1)
pub(crate) fn in_reclaim() -> bool {
    sched::live::current().is_some_and(|task| task.reclaim_active.load(Ordering::Acquire))
}
impl Drop for ReclaimContext {
    fn drop(&mut self) { self.0.store(false, Ordering::Release); }
}

/// Reclaim one inactive anonymous LRU page when the buddy allocator is empty.
///
/// LRU isolation is completed before the page lock or any address-space lock
/// is taken. A failed transaction puts the page back on its original list;
/// only a fully converted rmap set consumes the isolation token. This keeps
/// direct reclaim out of the PMM-wide PFN scan and prevents an allocator
/// retry from observing a partially reclaimed page. The caller's reclaim pass
/// holds `_context`. # C: O(rmap mappings + one page I/O)
pub(crate) fn reclaim_one_anon_page_in(_context: &ReclaimContext) -> bool {
    if !crate::swap::has_writable_area() {
        #[cfg(feature = "debug-pmm")]
        PAGEOUT_NO_SWAP.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    let isolated = match crate::setup::isolate_inactive_anon_lru() {
        Ok(Some(isolated)) => isolated,
        Ok(None) | Err(_) => {
            #[cfg(feature = "debug-pmm")]
            PAGEOUT_NO_ISOLATION.fetch_add(1, Ordering::Relaxed);
            return false;
        },
    };
    reclaim_isolated_anon_page(isolated)
}

/// Reclaim one inactive anonymous page owned by `memcg`.  Used by the
/// memcg pressure transaction after a real high/max transition; it shares the
/// exact rmap-verified pageout path with global direct reclaim.
/// # C: O(N_inactive_anon + rmap mappings + one page I/O)
pub(crate) fn reclaim_one_anon_page_memcg(memcg: u64) -> bool {
    let Some(_context) = ReclaimContext::enter() else { return false; };
    if !crate::swap::has_writable_area() { return false; }
    let isolated = match crate::setup::isolate_inactive_anon_lru_memcg(memcg) {
        Ok(Some(isolated)) => isolated,
        Ok(None) | Err(_) => return false,
    };
    reclaim_isolated_anon_page(isolated)
}

/// Execute one page-out transaction after a reclaim owner isolated an anon
/// LRU member. The LRU lock is never held across the page lock, rmap walk, or
/// page-table locks, preserving the PMM lock order.
fn reclaim_isolated_anon_page(isolated: crate::reclaim::Isolation) -> bool {
    let pa = isolated.pfn().0 * PAGE_BYTES;
    let _pin = IsolationPin(pa);
    if !crate::setup::try_lock_page(pa) {
        #[cfg(feature = "debug-pmm")]
        PAGEOUT_LOCKED.fetch_add(1, Ordering::Relaxed);
        let _ = crate::setup::putback_isolated_lru(isolated);
        return false;
    }
    let reclaimed = reclaim_locked_anon_page(pa);
    if reclaimed == NO_RECLAIMED_MAPPINGS {
        #[cfg(feature = "debug-pmm")]
        PAGEOUT_NO_MAPPING.fetch_add(1, Ordering::Relaxed);
        crate::kassert!(crate::setup::putback_isolated_lru(isolated).is_ok(), "reclaim putback lru invariant");
        let _ = crate::setup::unlock_page(pa);
        return false;
    }
    // All source PTEs are now non-present swap leaves. Drop LRU ownership
    // before the matching PTE references can reach final PMM free below.
    crate::kassert!(crate::setup::release_isolated_lru(isolated).is_ok(), "reclaim release lru invariant");
    let _ = crate::setup::unlock_page(pa);
    // The source PTEs are all non-present before their physical references
    // are released. `rmap_aware_dec...` owns the transition through its
    // non-sleeping anon-vma gate and runs after the I/O page lock is dropped.
    for _ in NO_RECLAIMED_MAPPINGS..reclaimed {
        // SAFETY: one exact source PTE was replaced by a swap PTE per loop.
        unsafe { crate::setup::rmap_aware_dec_and_maybe_free(pa); }
    }
    #[cfg(feature = "debug-pmm")]
    PAGEOUT_SUCCESS_PAGES.fetch_add(reclaimed as u64, Ordering::Relaxed);
    true
}

/// Pageout outcome counters used by the PMM OOM snapshot.  They are
/// diagnostic-only and deliberately lock-free so the OOM path cannot recurse
/// through allocation while explaining a failed reclaim.
#[cfg(feature = "debug-pmm")]
pub(crate) fn debug_pageout_snapshot() -> [u64; 5] {
    [
        PAGEOUT_NO_SWAP.load(Ordering::Relaxed),
        PAGEOUT_NO_ISOLATION.load(Ordering::Relaxed),
        PAGEOUT_LOCKED.load(Ordering::Relaxed),
        PAGEOUT_NO_MAPPING.load(Ordering::Relaxed),
        PAGEOUT_SUCCESS_PAGES.load(Ordering::Relaxed),
    ]
}

#[cfg(feature = "debug-pmm")]
pub(crate) fn debug_pageout_reasons() -> [u64; 10] {
    core::array::from_fn(|index| PAGEOUT_REASON[index].load(Ordering::Relaxed))
}

#[cfg(feature = "debug-pmm")]
pub(crate) fn debug_pageout_swap_errors() -> [u64; 6] {
    core::array::from_fn(|index| PAGEOUT_SWAP_ERROR[index].load(Ordering::Relaxed))
}

#[cfg(feature = "debug-pmm")]
pub(crate) fn debug_window_reasons() -> [u64; 10] { window::debug_reasons() }

/// Apply Linux `MADV_PAGEOUT` to the anonymous resident pages in one VMA
/// range. Each candidate enters the exact same rmap-verified transaction as
/// allocator direct reclaim; an absent, shared, locked, or already-swapped
/// page is a permitted best-effort skip. # C: O(pages · rmap mappings)
pub fn pageout_anon_range(as_: &AddressSpace, start: u64, len: u64) -> i64 {
    let Some(_context) = ReclaimContext::enter() else { return 0; };
    let Some(end) = start.checked_add(len) else { return 0; };
    let mut va = start;
    while va < end {
        let isolated = (|| {
            let layout = as_.try_read_reclaim_vmas()?;
            let vma = layout.find_containing(UserVirtAddr::new(va)?)?;
            if !matches!(vma.backing, VmaBacking::Anonymous) { return None; }
            let _pt = as_.try_reclaim_pt()?;
            // SAFETY: the layout and PTE guards keep this exact resident mapping
            // live until isolation takes its physical reference under the LRU lock.
            let pa = unsafe { super::foreign::read_foreign_leaf_pa(as_.root_pa(), va, hhdm_offset()) }?;
            crate::setup::isolate_anon_pfn_with_pin(pa & !PAGE_MASK, true).ok().flatten()
        })();
        if let Some(isolated) = isolated { let _ = reclaim_isolated_anon_page(isolated); }
        va = match va.checked_add(PAGE_BYTES) { Some(next) => next, None => break };
    }
    0
}

fn reclaim_locked_anon_page(pa: u64) -> usize {
    let Some((family, index)) = crate::setup::anon_owner_and_index(pa) else {
        #[cfg(feature = "debug-pmm")]
        pageout_reason(0);
        return 0;
    };
    let count = crate::setup::frame_mapcount(pa) as usize;
    if count == 0 {
        #[cfg(feature = "debug-pmm")]
        pageout_reason(1);
        return 0;
    }
    let mut ptes = Vec::new();
    if ptes.try_reserve_exact(count).is_err() {
        #[cfg(feature = "debug-pmm")]
        pageout_reason(2);
        return 0;
    }
    let mapped = super::foreign::walk_anon_mappers(pa, &family, index, |mm, va| {
        if ptes.len() == count { return; }
        if let Some(va) = UserVirtAddr::new(va) { ptes.push(ReclaimPte { mm: Arc::clone(mm), va }); }
    });
    if mapped != count || ptes.len() != count {
        #[cfg(feature = "debug-pmm")]
        pageout_reason(3);
        return 0;
    }
    ptes.sort_unstable_by_key(|pte| (pte.mm.root_pa(), pte.va.as_u64()));
    ptes.dedup_by_key(|pte| (pte.mm.root_pa(), pte.va.as_u64()));
    if ptes.len() != count {
        #[cfg(feature = "debug-pmm")]
        pageout_reason(4);
        return 0;
    }
    let mut image = Vec::new();
    if image.try_reserve_exact(PAGE_BYTES as usize).is_err() {
        #[cfg(feature = "debug-pmm")]
        pageout_reason(5);
        return 0;
    }
    image.resize(PAGE_BYTES as usize, 0);
    if !with_frozen_page(&family, index, pa, &ptes, &mut image, None) {
        #[cfg(feature = "debug-pmm")]
        pageout_reason(6);
        return 0;
    }

    // All mm and PT guards have been released and original permissions restored.
    let memcg = crate::setup::memcg_for_pa(pa);
    if memcg == cgroup::NO_MEMCG || !cgroup::try_charge_swap(memcg, PAGE_BYTES) {
        #[cfg(feature = "debug-pmm")]
        pageout_reason(7);
        return 0;
    }
    let (entry, mut image) = match crate::swap::store_owned_page(image, memcg) {
        Ok(entry) => entry,
        Err(error) => {
            let _ = &error;
            #[cfg(feature = "debug-pmm")]
            {
                pageout_reason(8);
                pageout_swap_error(&error);
            }
            cgroup::uncharge_swap(memcg, PAGE_BYTES);
            return 0;
        }
    };
    let mut refs = FIRST_RECLAIM_MAPPING;
    while refs < count && crate::swap::retain_page(entry).is_ok() { refs += 1; }
    if refs == count && with_frozen_page(&family, index, pa, &ptes, &mut image, Some(entry)) { return count; }
    for _ in 0..refs { let _ = crate::swap::free_page(entry); }
    #[cfg(feature = "debug-pmm")]
    pageout_reason(9);
    0
}

/// Invalidate one PTE transition on every CPU currently running `mm`.
/// Reclaim owners that replace a present page with a non-present transient
/// state must use this before copying or releasing the old frame. # C: O(CPUs)
pub fn flush_reclaim_mapping(mm: &AddressSpace, va: u64) {
    // aarch64: `tlbi vae1is` is inner-shareable, so this single instruction
    // invalidates `va` on EVERY CPU, and it must be issued UNCONDITIONALLY —
    // `shootdown_others_va` below is a no-op on aarch64 (arm64 has no TLB IPI;
    // `arch-irq::tlb` is x86-only). Reclaim normally walks a FOREIGN mm via
    // rmap, so gating this on "this CPU runs mm" left the common case with no
    // invalidation at all before the frame was swapped out and reused. oxide
    // runs every address space at ASID 0, so the VA operand alone matches the
    // foreign mm's entries (Linux passes `ASID(mm)` explicitly for this).
    #[cfg(target_arch = "aarch64")]
    // SAFETY: privileged TLB invalidation legal at EL1; dropping a stale
    // translation is always sound.
    unsafe { hal_aarch64::flush_local_va(va); }

    // x86_64: `invlpg` only affects the currently-loaded CR3, so it is useful
    // only when this CPU actually runs `mm`; peer CPUs are covered by the
    // synchronous IPI below (Linux `flush_tlb_others`).
    #[cfg(target_arch = "x86_64")]
    {
        let current_root = sched::live::current()
            // SAFETY: read-only borrow of the RUNNING task's own mm slot; only
            // a task replaces its own mm, and it is here rather than in execve,
            // so `mm_ref`'s no-concurrent-mutator precondition holds.
            .and_then(|task| unsafe { task.mm_ref() })
            .map(|current_mm| current_mm.root_pa());
        if current_root == Some(mm.root_pa()) {
            // SAFETY: this CPU currently runs `mm`; invalidate its just-mutated VA.
            unsafe { hal_x86_64::flush_local_va(va); }
        }
    }
    hal::tlb::shootdown_others_va(va, mm.cpumask_full().as_words());
}
