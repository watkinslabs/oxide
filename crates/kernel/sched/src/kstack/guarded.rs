//! One guarded kernel stack: allocation, mapping, release (`StackSize` says
//! how many of the slot's top pages are mapped).
use core::sync::atomic::Ordering;
use hal::{MmuOps, PageFlags, PageSize, Pa, Va};

use super::{classify, frame_alloc, frame_free, recycle, slot_stack_lo, slot_top, span_of, tag_slot,
    FrameAllocFn, Mmu, StackSize, NEXT_FRESH, MAX_STACKS, PAGE, RECYCLE};
#[cfg(feature = "debug-armctx")]
use super::{OWNER, LAST_FREE, OWNER_LIVE};

/// An owned guarded kernel stack. Exposes the usable region as a slice; frees
/// its frames and recycles its slot on drop. Two words: a callback's waiting
/// frame moves one by value, and its frames are found from the page table.
pub struct GuardedStack {
    slot: u32,
    size: StackSize,
}

impl GuardedStack {
    /// One-past-the-last usable byte (the initial SP). # C: O(1)
    pub fn top(&self) -> *mut u8 { slot_top(self.slot as usize) as *mut u8 }
    /// Lowest usable byte; the bytes below it in the slot are unmapped. # C: O(1)
    pub fn base(&self) -> *mut u8 { slot_stack_lo(self.slot as usize, self.size) as *mut u8 }
    /// Usable length. # C: O(1)
    pub fn len(&self) -> usize { self.size.bytes() }
    /// Size class. # C: O(1)
    pub fn size(&self) -> StackSize { self.size }
    /// # C: O(1)
    pub fn is_empty(&self) -> bool { false }
    /// Usable stack region as a slice.
    /// # SAFETY: exclusive while the owning task is not running on it (spawn
    /// setup / teardown only); the pages are mapped RW for `len()`.
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: [base, base+len) is mapped RW by `alloc`.
        unsafe { core::slice::from_raw_parts(self.base() as *const u8, self.len()) }
    }
    /// Mutable usable stack region.
    /// # SAFETY: same as `as_slice`; caller ensures no concurrent stack use.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: mapped RW by `alloc`; caller-exclusive per fn contract.
        unsafe { core::slice::from_raw_parts_mut(self.base() as *mut u8, self.len()) }
    }
}

impl Drop for GuardedStack {
    /// Unmap the stack pages, return the frames to the PMM, recycle the slot.
    /// The guard below was never mapped. # C: O(pages)
    fn drop(&mut self) {
        // Untag before the slot is recycled: a stack still being used after its
        // slot was freed must report UNOWNED, not the kind it used to be.
        tag_slot(self.slot as usize, classify::TAG_NONE);
        #[cfg(feature = "debug-armctx")]
        {
            let prev = OWNER[self.slot as usize].swap(0, Ordering::AcqRel);
            LAST_FREE[self.slot as usize].store(prev & !OWNER_LIVE, Ordering::Release);
        }
        let lo = self.base() as u64;
        for i in 0..self.size.pages() {
            let va = Va(lo + i * PAGE);
            let pa = <Mmu as MmuOps>::translate(va).map(|(pa, _)| pa.0);
            // SAFETY: this stack owns [lo, lo+len); unmap its own leaf, then
            // free the backing frame. No other mapping aliases these frames.
            unsafe { <Mmu as MmuOps>::unmap(va, PageSize::P4K); }
            if let Some(pa) = pa { frame_free(pa); }
        }
        RECYCLE.lock().release(self.slot);
    }
}

/// Allocate a guarded kernel stack of `size`, or `None` if frames/slots are
/// exhausted (the caller fails its spawn or call). # C: O(pages)
pub fn alloc(size: StackSize) -> Option<GuardedStack> { alloc_from(frame_alloc, size) }

fn claim_fresh() -> Option<u32> {
    let s = NEXT_FRESH.fetch_add(1, Ordering::AcqRel);
    if s >= MAX_STACKS { NEXT_FRESH.fetch_sub(1, Ordering::AcqRel); return None; }
    Some(s as u32)
}

fn alloc_from(frame_alloc: FrameAllocFn, size: StackSize) -> Option<GuardedStack> {
    // Pick a slot WITHOUT holding the lock across frame alloc / mapping (those
    // take Buddy/PageTable-rank locks; KStack is a leaf above them).
    let Some(slot) = recycle::next_slot(&RECYCLE, || NEXT_FRESH.load(Ordering::Acquire) < MAX_STACKS,
        claim_fresh, super::flush_slots_everywhere) else { return None };
    let lo = slot_stack_lo(slot as usize, size);
    let mut got = 0u64;
    while got < size.pages() {
        let Some(pa) = frame_alloc() else { break };
        // SAFETY: fresh frame; VA is this slot's stack page, mapped once RW
        // cacheable so the task can execute on it.
        unsafe { <Mmu as MmuOps>::map(Va(lo + got * PAGE), Pa(pa), PageFlags::READ | PageFlags::WRITE, PageSize::P4K); }
        got += 1;
    }
    if got != size.pages() {
        // Partial: unmap and free the pages mapped so far, recycle the slot.
        for i in 0..got {
            let va = Va(lo + i * PAGE);
            let pa = <Mmu as MmuOps>::translate(va).map(|(pa, _)| pa.0);
            // SAFETY: we just mapped this page; tear it down + free its frame.
            unsafe { <Mmu as MmuOps>::unmap(va, PageSize::P4K); }
            if let Some(pa) = pa { frame_free(pa); }
        }
        RECYCLE.lock().release(slot);
        return None;
    }
    // Zero the stack (the old Box was zero-initialized; keep that contract).
    // SAFETY: [lo, lo+len) is now mapped RW and owned by this new stack.
    unsafe { core::ptr::write_bytes(lo as *mut u8, 0, size.bytes()); }
    tag_slot(slot as usize, classify::tag_of(classify::TAG_TASK, size));
    Some(GuardedStack { slot, size })
}

/// Allocate a guarded stack and LEAK it as a permanent per-CPU stack
/// (the hardirq/IRQ stack, F699). Returns the 16-aligned top, or `None` on
/// frame/slot exhaustion. `mem::forget` skips `Drop` so the frames stay mapped
/// for the kernel lifetime — an IRQ stack, like an x86 IST stack, is never
/// freed. # C: O(pages)
pub fn alloc_leaked_top() -> Option<u64> {
    alloc_leaked_top_with(frame_alloc)
}

/// Allocate a permanent per-CPU IRQ stack using a caller-selected allocator.
/// CPU-entry paths pass a NOWAIT allocator because they have no task context
/// in which reclaim or OOM selection can run.
/// # C: O(pages)
pub fn alloc_leaked_top_with(alloc: FrameAllocFn) -> Option<u64> {
    let s = alloc_from(alloc, StackSize::Thread)?;
    let top = s.top() as u64;
    core::mem::forget(s);
    // Register it, so a guard-page hit on this stack can be NAMED. Without
    // this the fault report cannot tell an interrupt stack from a task stack:
    // both are slots of one window, and only the registration distinguishes
    // them.
    if let Some(span) = span_of(top - 1) { tag_slot(span.slot, classify::TAG_IRQ); }
    Some(top)
}

/// Bytes left below the current stack pointer on the guarded stack it runs
/// on; `usize::MAX` off the window (boot and idle stacks, hosted tests),
/// which no stack-margin refusal judges. # C: O(1)
pub fn remaining_here() -> usize {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    let sp = hal_x86_64::current_stack_pointer();
    #[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
    let sp = hal_aarch64::current_stack_pointer();
    #[cfg(not(target_os = "oxide-kernel"))]
    let sp = 0u64;
    span_of(sp).map_or(usize::MAX, |span| span.headroom(sp) as usize)
}
