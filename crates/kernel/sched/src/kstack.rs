//! Guard-paged kernel-stack allocator — Linux `CONFIG_VMAP_STACK` (C213).
//!
//! Every kernel thread stack is `THREAD_SIZE` (16 KiB = 4 pages, matching Linux
//! x86_64 `CONFIG_THREAD_SIZE_ORDER=2` / aarch64) mapped 4 KiB-granular in a
//! dedicated kernel VA window, with an **unmapped guard page immediately
//! below** the lowest stack byte. A stack overflow writes into the guard and
//! takes an immediate `#PF` at the offending instruction — it can no longer
//! silently scribble the adjacent heap block (the ~90% boot corruptor).
//!
//! Replaces the old scattered `vec![0u8; 16*1024].into_boxed_slice()` stacks
//! (kthread + every spawn path) — one allocator, one shape.
//!
//! `sched` cannot depend on `pmm` (pmm depends on sched), so the physical
//! frames come from a hook kmain installs from pmm. Page-table mapping uses the
//! HAL `MmuOps` (already a sched dependency) and the frame-alloc hook the HAL
//! itself holds for intermediate tables.
use core::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
#[cfg(feature = "debug-armctx")]
use core::sync::atomic::AtomicU32;
use hal::{MmuOps, PageFlags, PageSize, Pa, Va};
use sync::{KStack as KStackLock, Spinlock};

#[cfg(target_arch = "x86_64")]
use hal_x86_64::mmu_ops::X86Mmu as Mmu;
#[cfg(target_arch = "aarch64")]
use hal_aarch64::mmu_ops::ArmMmu as Mmu;

pub(crate) const PAGE: u64 = hal::PAGE_SIZE_BYTES;
/// 16 KiB usable stack = Linux `THREAD_SIZE`, on both arches.
///
/// Briefly raised to 32 KiB while chasing the aarch64 `-smp 2` overflows and put
/// back: the overflows were softirq depth landing on the wrong stack, not task
/// frames being too large, and 32 KiB regressed x86 while fixing nothing that
/// the real fixes did not already fix. Current task- and IRQ-stack maxima are
/// derived from each linked kernel by `make stack-gate` and `make irq-gate`;
/// those routine gates, not a hand-maintained measurement or deleted scratch
/// file, are the source of truth. The original fault analysis is archived in
/// `scratch/fixed-issues.md` under B1725/C270.
pub const KSTACK_BYTES: usize = hal::KERNEL_STACK_BYTES;
const STACK_PAGES: u64 = KSTACK_BYTES as u64 / PAGE;
const _: () = assert!(KSTACK_BYTES as u64 % PAGE == 0);
/// One unmapped guard page below each stack. Slot = guard + stack pages.
const SLOT_PAGES: u64 = STACK_PAGES + 1;
pub(crate) const SLOT_BYTES: u64 = SLOT_PAGES * PAGE;
/// Dedicated kernel VA window, disjoint from HHDM, the device-BAR window
/// (`0xffff_fd00_…`) and the debug-efence arena (`0xffff_fc00_…`).
pub(crate) const KSTACK_VA_BASE: u64 = 0xffff_fb00_0000_0000;
/// Max concurrent kernel stacks (slots recycle on task exit). 16384 * 16 KiB =
/// 256 MiB of frames only if every slot is live at once; steady-state is far
/// less because slots recycle.
pub(crate) const MAX_STACKS: usize = 16384;

/// Largest task-stack usage observed by the lifetime scanner.
static MAX_STACK_USAGE: AtomicUsize = AtomicUsize::new(0);
/// Largest per-CPU hard-IRQ-stack usage observed by the IRQ/softirq paths.
static MAX_IRQ_STACK_USAGE: AtomicUsize = AtomicUsize::new(0);

fn record_stack_usage(bytes: usize) {
    let mut old = MAX_STACK_USAGE.load(Ordering::Relaxed);
    while bytes > old {
        match MAX_STACK_USAGE.compare_exchange_weak(old, bytes, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(next) => old = next,
        }
    }
}

/// Record a task's zero-fill watermark before its stack is released.
/// # C: O(KSTACK_BYTES)
pub fn record_task_usage(stack: &GuardedStack) {
    record_stack_usage(KSTACK_BYTES - classify::unused_bytes(stack.as_slice()));
}

/// Maximum task-stack bytes observed since boot.
/// # C: O(1)
pub fn max_task_usage() -> usize { MAX_STACK_USAGE.load(Ordering::Relaxed) }

/// Record the current per-CPU hard-IRQ stack watermark, if this CPU is on one.
/// The stack is zero-filled once at allocation, so scanning its low end gives
/// the lifetime high-water mark even though the stack itself is permanent.
/// # C: O(KSTACK_BYTES)
pub fn record_irq_stack_usage() {
    let sp = {
        #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
        { hal_x86_64::current_stack_pointer() }
        #[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
        { hal_aarch64::current_stack_pointer() }
        #[cfg(not(target_os = "oxide-kernel"))]
        { 0 }
    };
    let Some(span) = span_of(sp) else { return; };
    if classify::kind_from_tag(SLOT_TAG[span.slot].load(Ordering::Acquire)) != classify::StackKind::Irq { return; }
    // SAFETY: span names the live, permanently mapped IRQ stack slot selected
    // by the current architectural SP; this read-only scan cannot race a free.
    let bytes = unsafe { core::slice::from_raw_parts(span.stack_lo as *const u8, KSTACK_BYTES) };
    record_max(&MAX_IRQ_STACK_USAGE, KSTACK_BYTES - classify::unused_bytes(bytes));
}

fn record_max(dst: &AtomicUsize, bytes: usize) {
    let mut old = dst.load(Ordering::Relaxed);
    while bytes > old {
        match dst.compare_exchange_weak(old, bytes, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(next) => old = next,
        }
    }
}

/// Maximum per-CPU hard-IRQ-stack bytes observed since boot.
/// # C: O(1)
pub fn max_irq_usage() -> usize { MAX_IRQ_STACK_USAGE.load(Ordering::Relaxed) }

/// Emit the operator-facing stack watermark and hard-IRQ nesting report.
/// # C: O(number of CPUs)
pub fn emit_usage_report() {
    klog::write_raw(b"[sysrq] stack usage task=");
    klog::write_dec_u64(max_task_usage() as u64);
    klog::write_raw(b" irq=");
    klog::write_dec_u64(max_irq_usage() as u64);
    klog::write_raw(b" max_irq_depth=");
    klog::write_dec_u64(crate::preempt::max_hardirq_depth() as u64);
    klog::write_raw(b"\n");
}

pub mod classify;
/// aarch64 bad-stack probe body (`badstack::report`), installed by kmain.
#[cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]
pub mod badstack;
mod recycle;
pub use classify::{Span, StackKind, span_of};

/// What each slot is, so a guard-page hit can NAME the stack.
///
/// A task stack and the per-CPU interrupt stack are slots of one window, so a
/// faulting address cannot say which it is — the tag written when the slot is
/// handed out is the only thing that can. Cleared on free, so a slot nobody
/// owns reports as such instead of reading as an ordinary task stack.
///
/// Plain atomics: the fault path reads this, including from the double-fault
/// handler, and must not take a lock.
static SLOT_TAG: [AtomicU8; MAX_STACKS] =
    [const { AtomicU8::new(classify::TAG_NONE) }; MAX_STACKS];

pub(crate) fn tag_slot(slot: usize, tag: u8) {
    if slot < MAX_STACKS { SLOT_TAG[slot].store(tag, Ordering::Release); }
}

/// Name the stack a faulting address belongs to, with its bounds.
///
/// The reference classifies the address in its double-fault handler and prints
/// the stack's NAME; here the same question was answered by hand, from a
/// register dump, across several sessions. Lock-free — one atomic load and
/// arithmetic — so it is safe from the fault path.
/// # C: O(1)
/// The most-repeated code address on a slot's stack, with its count; `(0, 0)`
/// for a freed slot, whose pages are unmapped (`classify::is_mapped`).
/// Lock-free.
/// # C: O(KSTACK_BYTES/8)
pub fn stack_top_repeat(span: &Span) -> (u64, u32) {
    if !classify::is_mapped(slot_kind(span.slot)) { return (0, 0); }
    let n = ((span.stack_hi - span.stack_lo) / 8) as usize;
    // SAFETY: [stack_lo, stack_hi) is this slot's mapped stack; reading it as words is a plain aligned read of memory that is mapped for the kernel's lifetime once handed out.
    let words = unsafe { core::slice::from_raw_parts(span.stack_lo as *const u64, n) };
    let (text_lo, text_hi) = kernel_text_bounds();
    classify::top_repeat(words, text_lo, text_hi)
}

/// Fallback text bounds for hosted tests, which do not link the kernel script.
#[cfg(not(target_os = "oxide-kernel"))]
const TEXT_LO: u64 = 0xffff_ffff_8000_0000;
#[cfg(not(target_os = "oxide-kernel"))]
const TEXT_HI: u64 = 0xffff_ffff_8200_0000;

#[cfg(target_os = "oxide-kernel")]
unsafe extern "C" {
    static __text_boot_start: u8;
    static __text_end: u8;
}

/// Linked core-image text bounds used to classify saved return addresses.
/// # C: O(1)
pub(crate) fn kernel_text_bounds() -> (u64, u64) {
    #[cfg(target_os = "oxide-kernel")]
    {
        // Linker-script symbols bracket executable core text; their addresses
        // are valid for the complete lifetime of the loaded kernel image.
        (core::ptr::addr_of!(__text_boot_start) as u64, core::ptr::addr_of!(__text_end) as u64)
    }
    #[cfg(not(target_os = "oxide-kernel"))]
    { (TEXT_LO, TEXT_HI) }
}

/// Name the stack a faulting address belongs to, with its bounds.
///
/// The reference classifies the address in its double-fault handler and prints
/// the stack's NAME; here the same question was answered by hand, from a
/// register dump, across several sessions. Lock-free — one atomic load and
/// arithmetic — so it is safe from the fault path.
/// # C: O(1)
pub fn describe_fault(va: u64) -> Option<(StackKind, Span)> {
    let span = span_of(va)?;
    Some((slot_kind(span.slot), span))
}

fn slot_kind(slot: usize) -> StackKind {
    classify::kind_from_tag(SLOT_TAG.get(slot).map_or(classify::TAG_NONE, |t| t.load(Ordering::Acquire)))
}

/// `fn() -> Option<pa>` and `fn(pa)` frame hooks, installed by kmain from pmm.
type FrameAllocFn = fn() -> Option<u64>;
type FrameFreeFn = fn(u64);
static FRAME_ALLOC: AtomicU64 = AtomicU64::new(0);
static FRAME_FREE: AtomicU64 = AtomicU64::new(0);

/// Install the PMM frame hooks + establish the window's top-level page-table
/// entry so every later-forked address space inherits the shared kstack
/// sub-tree. `boot_alloc` must not enter task reclaim because this runs before
/// any task can be selected; `runtime_alloc` serves ordinary task stacks after
/// boot. Call once after the MMU + PMM are up, before spawning.
/// # C: O(1)
pub fn init(boot_alloc: FrameAllocFn, runtime_alloc: FrameAllocFn, free: FrameFreeFn) {
    FRAME_ALLOC.store(runtime_alloc as usize as u64, Ordering::Release);
    FRAME_FREE.store(free as usize as u64, Ordering::Release);
    // Establish the L4→…→leaf chain for the window (one sentinel page) so the
    // kernel-half PML4 entry exists in the master before any fork copies it;
    // on-demand stack maps then only add lower tables under the SHARED sub-tree
    // (visible to every AS without a further resync). The sentinel sits in slot
    // 0's guard region and is never handed out as a stack.
    if let Some(pa) = boot_alloc() {
        // SAFETY: fresh frame from the PMM hook; VA is this private window's
        // base, mapped once as an inert sentinel to publish the sub-tree.
        unsafe { <Mmu as MmuOps>::map(Va(KSTACK_VA_BASE), Pa(pa), PageFlags::READ, PageSize::P4K); }
        #[cfg(target_arch = "x86_64")]
        // SAFETY: pure PML4 kernel-half copy active→master after the sentinel map.
        unsafe { hal_x86_64::mmu_ops::resync_kernel_master(); }
    }
    NEXT_FRESH.store(1, Ordering::Release); // slot 0 reserved by the sentinel
    #[cfg(feature = "debug-boot")]
    {
        klog::write_raw(b"[KSTACK] guard-paged stacks armed va=");
        klog::write_hex_u64(KSTACK_VA_BASE);
        klog::write_raw(b" thread_size=");
        klog::write_dec_u64(KSTACK_BYTES as u64);
        klog::write_raw(b"\n");
    }
}

fn frame_alloc() -> Option<u64> {
    let raw = FRAME_ALLOC.load(Ordering::Acquire);
    if raw == 0 { return None; }
    // SAFETY: stored only by `init` from a valid `FrameAllocFn`.
    let f: FrameAllocFn = unsafe { core::mem::transmute(raw as usize) };
    f()
}
fn frame_free(pa: u64) {
    let raw = FRAME_FREE.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: stored only by `init` from a valid `FrameFreeFn`.
    let f: FrameFreeFn = unsafe { core::mem::transmute(raw as usize) };
    f(pa);
}

/// debug-armctx slot provenance. `OWNER[slot]` = the tid that installed this
/// stack, tagged `OWNER_LIVE` while its `GuardedStack` is alive; `LAST_FREE[slot]`
/// = the tid whose stack last released the slot. A fatal-fault post-mortem maps
/// the faulting SP to its slot and reports both, so "running on a stack whose
/// slot was recycled under us" is a one-line answer instead of a hypothesis.
#[cfg(feature = "debug-armctx")]
const OWNER_LIVE: u32 = 1 << 31;
#[cfg(feature = "debug-armctx")]
static OWNER: [AtomicU32; MAX_STACKS] = [const { AtomicU32::new(0) }; MAX_STACKS];
#[cfg(feature = "debug-armctx")]
static LAST_FREE: [AtomicU32; MAX_STACKS] = [const { AtomicU32::new(0) }; MAX_STACKS];

/// Record the tid that owns this stack. No-op unless debug-armctx.
/// # C: O(1)
pub fn note_owner(top: *mut u8, tid: u32) {
    #[cfg(feature = "debug-armctx")]
    if let Some(slot) = slot_of_va(top as u64 - 1) {
        OWNER[slot].store(tid | OWNER_LIVE, Ordering::Release);
    }
    #[cfg(not(feature = "debug-armctx"))]
    { let _ = (top, tid); }
}

/// Slot index containing `va`, or `None` when `va` is outside the window.
/// # C: O(1)
#[cfg(feature = "debug-armctx")]
pub fn slot_of_va(va: u64) -> Option<usize> {
    if va < KSTACK_VA_BASE { return None; }
    let slot = ((va - KSTACK_VA_BASE) / SLOT_BYTES) as usize;
    if slot >= MAX_STACKS { None } else { Some(slot) }
}

/// Post-mortem: describe the kstack slot a VA falls in as
/// `(slot, owner_tid, owner_live, last_freed_tid, stack_lo, stack_top)`.
/// Pass the LAST byte of a range, not one-past-the-end: `stack_top` itself
/// belongs to the next slot's guard page.
/// # C: O(1)
#[cfg(feature = "debug-armctx")]
pub fn describe_va(va: u64) -> Option<(usize, u32, bool, u32, u64, u64)> {
    let slot = slot_of_va(va)?;
    let o = OWNER[slot].load(Ordering::Acquire);
    Some((slot, o & !OWNER_LIVE, o & OWNER_LIVE != 0,
          LAST_FREE[slot].load(Ordering::Acquire),
          slot_stack_lo(slot), slot_stack_top(slot)))
}

/// Slot recycling (`recycle`): `NEXT_FRESH` bumps into never-used slots; a
/// freed slot is reused only after a purge flushed it on every CPU.
static RECYCLE: Spinlock<recycle::Recycler, KStackLock> = Spinlock::new(recycle::Recycler::new());
static NEXT_FRESH: AtomicUsize = AtomicUsize::new(1);

fn claim_fresh() -> Option<u32> {
    let s = NEXT_FRESH.fetch_add(1, Ordering::AcqRel);
    if s >= MAX_STACKS { NEXT_FRESH.fetch_sub(1, Ordering::AcqRel); return None; }
    Some(s as u32)
}

/// Invalidate the freed slots' stack pages on this CPU and every other
/// online CPU, waiting for all (Linux `flush_tlb_kernel_range`). The unmap
/// already flushed the freeing CPU only. # C: O(batch * pages) + IPI round trip
fn flush_slots_everywhere(slots: &[u32]) {
    let (mut lo, mut hi) = (u64::MAX, 0u64);
    for &slot in slots {
        let base = slot_stack_lo(slot as usize);
        for i in 0..STACK_PAGES {
            // SAFETY: invalidating a translation of this unmapped, unowned slot
            // page has no effect beyond this CPU's TLB.
            unsafe { <Mmu as MmuOps>::flush_va(Va(base + i * PAGE)); }
        }
        lo = lo.min(base);
        hi = hi.max(slot_stack_top(slot as usize));
    }
    if lo < hi { hal::tlb::shootdown_others_range(lo, hi, cpu::smp::online_cpumask().as_words()); }
}

#[inline]
fn slot_guard_va(slot: usize) -> u64 { KSTACK_VA_BASE + slot as u64 * SLOT_BYTES }
#[inline]
fn slot_stack_lo(slot: usize) -> u64 { slot_guard_va(slot) + PAGE }
#[inline]
fn slot_stack_top(slot: usize) -> u64 { slot_stack_lo(slot) + STACK_PAGES * PAGE }

/// An owned guard-paged kernel stack. Exposes the usable 16 KiB region as a
/// slice (drop-in for the old `Box<[u8]>`); frees its frames + recycles its
/// slot on drop.
pub struct GuardedStack {
    slot: u32,
    frames: [u64; STACK_PAGES as usize],
}

impl GuardedStack {
    /// One-past-the-last usable byte (the initial RSP). # C: O(1)
    pub fn top(&self) -> *mut u8 { slot_stack_top(self.slot as usize) as *mut u8 }
    /// Lowest usable byte (the guard page starts one page below). # C: O(1)
    pub fn base(&self) -> *mut u8 { slot_stack_lo(self.slot as usize) as *mut u8 }
    /// Usable length (16 KiB). # C: O(1)
    pub fn len(&self) -> usize { KSTACK_BYTES }
    /// # C: O(1)
    pub fn is_empty(&self) -> bool { false }
    /// Usable stack region as a slice.
    /// # SAFETY: exclusive while the owning task is not running on it (spawn
    /// setup / teardown only); the pages are mapped RW for KSTACK_BYTES.
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: [stack_lo, stack_lo+KSTACK_BYTES) is mapped RW by `alloc`.
        unsafe { core::slice::from_raw_parts(self.base() as *const u8, KSTACK_BYTES) }
    }
    /// Mutable usable stack region.
    /// # SAFETY: same as `as_slice`; caller ensures no concurrent stack use.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: mapped RW by `alloc`; caller-exclusive per fn contract.
        unsafe { core::slice::from_raw_parts_mut(self.base() as *mut u8, KSTACK_BYTES) }
    }
}

impl Drop for GuardedStack {
    /// Unmap the stack pages, return the frames to the PMM, recycle the slot.
    /// The guard page was never mapped. # C: O(STACK_PAGES)
    fn drop(&mut self) {
        // Untag before the slot is recycled: a stack still being used after its
        // slot was freed must report UNOWNED, not the kind it used to be.
        tag_slot(self.slot as usize, classify::TAG_NONE);
        #[cfg(feature = "debug-armctx")]
        {
            let prev = OWNER[self.slot as usize].swap(0, Ordering::AcqRel);
            LAST_FREE[self.slot as usize].store(prev & !OWNER_LIVE, Ordering::Release);
        }
        let lo = slot_stack_lo(self.slot as usize);
        for i in 0..STACK_PAGES {
            // SAFETY: this stack owns [lo, lo+16KiB); unmap its own leaf, then
            // free the backing frame. No other mapping aliases these frames.
            unsafe { <Mmu as MmuOps>::unmap(Va(lo + i * PAGE), PageSize::P4K); }
            frame_free(self.frames[i as usize]);
        }
        RECYCLE.lock().release(self.slot);
    }
}

/// Allocate a guard-paged kernel stack, or `None` if frames/slots are
/// exhausted (caller falls back / fails the spawn). # C: O(STACK_PAGES)
pub fn alloc() -> Option<GuardedStack> { alloc_from(frame_alloc) }

fn alloc_from(frame_alloc: FrameAllocFn) -> Option<GuardedStack> {
    // Pick a slot WITHOUT holding the lock across frame alloc / mapping (those
    // take Buddy/PageTable-rank locks; KStack is a leaf above them).
    let Some(slot) = recycle::next_slot(&RECYCLE, || NEXT_FRESH.load(Ordering::Acquire) < MAX_STACKS,
        claim_fresh, flush_slots_everywhere) else { return None };
    let lo = slot_stack_lo(slot as usize);
    let mut frames = [0u64; STACK_PAGES as usize];
    let mut got = 0usize;
    while got < STACK_PAGES as usize {
        match frame_alloc() {
            Some(pa) => {
                // SAFETY: fresh frame; VA is this slot's stack page, mapped once
                // RW cacheable so the task can execute on it.
                unsafe { <Mmu as MmuOps>::map(Va(lo + got as u64 * PAGE), Pa(pa), PageFlags::READ | PageFlags::WRITE, PageSize::P4K); }
                frames[got] = pa;
                got += 1;
            }
            None => break,
        }
    }
    if got != STACK_PAGES as usize {
        // Partial: unwind the pages we did map, free frames, recycle the slot.
        for i in 0..got {
            // SAFETY: we just mapped [lo+i*PAGE]; tear it down + free its frame.
            unsafe { <Mmu as MmuOps>::unmap(Va(lo + i as u64 * PAGE), PageSize::P4K); }
            frame_free(frames[i]);
        }
        RECYCLE.lock().release(slot);
        return None;
    }
    // Zero the stack (the old Box was zero-initialized; keep that contract).
    // SAFETY: [lo, lo+16KiB) is now mapped RW and owned by this new stack.
    unsafe { core::ptr::write_bytes(lo as *mut u8, 0, KSTACK_BYTES); }
    tag_slot(slot as usize, classify::TAG_TASK);
    Some(GuardedStack { slot, frames })
}

/// Allocate a guard-paged stack and LEAK it as a permanent per-CPU stack
/// (the hardirq/IRQ stack, F699). Returns the 16-aligned top, or `None` on
/// frame/slot exhaustion. `mem::forget` skips `Drop` so the frames stay mapped
/// for the kernel lifetime — an IRQ stack, like an x86 IST stack, is never
/// freed. # C: O(STACK_PAGES)
pub fn alloc_leaked_top() -> Option<u64> {
    alloc_leaked_top_with(frame_alloc)
}

/// Allocate a permanent per-CPU IRQ stack using a caller-selected allocator.
/// CPU-entry paths pass a NOWAIT allocator because they have no task context
/// in which reclaim or OOM selection can run.
/// # C: O(STACK_PAGES)
pub fn alloc_leaked_top_with(alloc: FrameAllocFn) -> Option<u64> {
    let s = alloc_from(alloc)?;
    let top = s.top() as u64;
    core::mem::forget(s);
    // Register it, so a guard-page hit on this stack can be NAMED. Without
    // this the fault report cannot tell an interrupt stack from a task stack:
    // both are slots of one window, and only the registration distinguishes
    // them.
    if let Some(span) = span_of(top - 1) { tag_slot(span.slot, classify::TAG_IRQ); }
    Some(top)
}
