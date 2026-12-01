//! x86 local preemption count. GS-relative instructions select the CPU and
//! access its count indivisibly with respect to interrupts and migration.

use core::arch::asm;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

// CPU ID occupies bytes 0..4 and the syscall stack pointer starts at byte 8.
const OFFSET: usize = 4;
static PAGES: [AtomicPtr<u8>; hal::MAX_CPUS] =
    [const { AtomicPtr::new(ptr::null_mut()) }; hal::MAX_CPUS];

/// Publish the CPU page for hotplug and remote diagnostic readers. # C: O(1)
/// # Safety
/// The caller owns a kernel-lifetime zeroed, aligned CPU page and publishes
/// it before the CPU begins updating its count. CPU hotplug reuses this page.
pub unsafe fn retain_page(cpu: usize, base: *mut u8) {
    PAGES[cpu].store(base, Ordering::Release);
}

/// Retained GS base for CPU restart. # C: O(1)
pub fn page_base(cpu: usize) -> *mut u8 {
    PAGES.get(cpu).map_or(ptr::null_mut(), |p| p.load(Ordering::Acquire))
}

/// Sample the same naturally aligned counter that the local CPU writes. # C: O(1)
pub fn on_cpu(cpu: usize) -> u32 {
    let page = page_base(cpu);
    if page.is_null() { return 0; }
    let value: u32;
    // SAFETY: retain_page guarantees lifetime and alignment. All count
    // accesses use naturally aligned 32-bit instructions. Only the owning
    // CPU writes this word; diagnostics require a coherent snapshot.
    unsafe { asm!("mov {v:e}, dword ptr [{page} + {off}]", page = in(reg) page,
                  v = out(reg) value, off = const OFFSET,
                  options(nostack, preserves_flags, readonly)); }
    value
}

/// Current CPU's preemption count. # C: O(1)
#[inline]
pub fn load() -> u32 {
    let value: u32;
    // SAFETY: kernel GS addresses this CPU's live page.
    unsafe { asm!("mov {v:e}, gs:[{off}]", v = out(reg) value, off = const OFFSET,
                  options(nostack, preserves_flags, readonly)); }
    value
}

/// Enter a preemption, softirq or IRQ nesting level. # C: O(1)
#[inline]
pub fn add(n: u32) {
    // SAFETY: only the owning CPU modifies this slot. An interrupt can occur
    // only between instructions, so the local update requires no LOCK prefix.
    unsafe { asm!("add dword ptr gs:[{off}], {n:e}", n = in(reg) n, off = const OFFSET,
                  options(nostack)); }
}

/// Leave a nesting level and return the previous count. # C: O(1)
#[inline]
pub fn sub(n: u32) -> u32 {
    let mut previous = n.wrapping_neg();
    // SAFETY: same single-writer guarantee as add. XADD also reads the old
    // value in the same instruction for the scheduler's reschedule decision.
    unsafe { asm!("xadd dword ptr gs:[{off}], {v:e}", v = inout(reg) previous,
                  off = const OFFSET, options(nostack)); }
    previous
}

/// Replace the local count at the scheduler recovery boundary. # C: O(1)
#[inline]
pub fn set(n: u32) {
    // SAFETY: kernel GS is installed and only the owning CPU writes.
    unsafe { asm!("mov dword ptr gs:[{off}], {n:e}", n = in(reg) n, off = const OFFSET,
                  options(nostack, preserves_flags)); }
}
