//! Guard-paged kernel-stack allocator — Linux `CONFIG_VMAP_STACK` (C213).
//!
//! Every kernel thread stack starts as `THREAD_SIZE` (16 KiB = 4 pages, matching
//! Linux x86_64 `CONFIG_THREAD_SIZE_ORDER=2` / aarch64) mapped 4 KiB-granular in
//! a dedicated kernel VA window, with **unmapped guard bytes immediately
//! below** the lowest stack byte. Size classes: `size` (`31fd§8`). A stack overflow writes into the guard and
//! takes an immediate `#PF` at the offending instruction — it can no longer
//! silently scribble the adjacent heap block (the ~90% boot corruptor).
//!
//! One allocator, one slot shape for every kernel stack. Children: `guarded`
//! (the owned stack, alloc/free), `size` (size classes), `classify` (naming a
//! faulting address), `recycle` (slot reuse), `badstack` (aarch64 report).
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
pub const KSTACK_BYTES: usize = StackSize::Thread.bytes();
/// Every slot is one guard page plus a `Large` stack's pages; a `Thread`
/// stack maps only the slot's top pages, leaving more guard below it.
const SLOT_PAGES: u64 = StackSize::Large.pages() + 1;
pub(crate) const SLOT_BYTES: u64 = SLOT_PAGES * PAGE;
/// Dedicated kernel VA window, disjoint from HHDM, the device-BAR window
/// (`0xffff_fd00_…`) and the debug-efence arena (`0xffff_fc00_…`).
pub(crate) const KSTACK_VA_BASE: u64 = 0xffff_fb00_0000_0000;
/// Max concurrent kernel stacks (slots recycle on task exit). The window spans
/// 16384 * 76 KiB of VA; frames are mapped only for each live stack's size.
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
    record_stack_usage(stack.len() - classify::unused_bytes(stack.as_slice()));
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
mod size;
mod guarded;
pub use classify::{Span, StackKind};
pub use size::{StackSize, LARGE_KSTACK_BYTES};
pub use guarded::{GuardedStack, alloc, alloc_leaked_top, alloc_leaked_top_with, remaining_here};

/// The span of the slot containing `va`, sized by the stack its tag records;
/// `None` outside the window. Lock-free (one atomic load).
/// # C: O(1)
pub fn span_of(va: u64) -> Option<Span> {
    let slot = classify::slot_of(va)?;
    classify::span_in(va, classify::size_from_tag(SLOT_TAG[slot].load(Ordering::Acquire)))
}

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
pub fn slot_of_va(va: u64) -> Option<usize> { classify::slot_of(va) }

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
          slot_stack_lo(slot, size_of_slot(slot)), slot_top(slot)))
}

/// Slot recycling (`recycle`): `NEXT_FRESH` bumps into never-used slots; a
/// freed slot is reused only after a purge flushed it on every CPU.
static RECYCLE: Spinlock<recycle::Recycler, KStackLock> = Spinlock::new(recycle::Recycler::new());
static NEXT_FRESH: AtomicUsize = AtomicUsize::new(1);


/// Invalidate the freed slots' stack pages on this CPU and every other
/// online CPU, waiting for all (Linux `flush_tlb_kernel_range`). The unmap
/// already flushed the freeing CPU only. # C: O(batch * pages) + IPI round trip
fn flush_slots_everywhere(slots: &[u32]) {
    let (mut lo, mut hi) = (u64::MAX, 0u64);
    // A freed slot may have held either size: flush every page a `Large`
    // stack could have mapped.
    for &slot in slots {
        let base = slot_stack_lo(slot as usize, StackSize::Large);
        for i in 0..StackSize::Large.pages() {
            // SAFETY: invalidating a translation of this unmapped, unowned slot
            // page has no effect beyond this CPU's TLB.
            unsafe { <Mmu as MmuOps>::flush_va(Va(base + i * PAGE)); }
        }
        lo = lo.min(base);
        hi = hi.max(slot_top(slot as usize));
    }
    if lo < hi { hal::tlb::shootdown_others_range(lo, hi, cpu::smp::online_cpumask().as_words()); }
}

#[inline]
fn slot_top(slot: usize) -> u64 { KSTACK_VA_BASE + (slot as u64 + 1) * SLOT_BYTES }
#[inline]
fn slot_stack_lo(slot: usize, size: StackSize) -> u64 { slot_top(slot) - size.bytes() as u64 }
#[cfg(feature = "debug-armctx")]
fn size_of_slot(slot: usize) -> StackSize { classify::size_from_tag(SLOT_TAG[slot].load(Ordering::Acquire)) }
