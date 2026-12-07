// The DS and ES selectors of the running thread.
//
// In 64-bit mode neither register affects addressing, but user code can load
// and read them, so each thread keeps its own pair: the context switch saves
// the outgoing values and loads the incoming ones, and a new image starts
// with the pair its ABI defines. The kernel never relies on either register.

/// Read this CPU's live DS and ES. # C: O(1)
pub fn read() -> (u16, u16) {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        let (ds, es): (u16, u16);
        // SAFETY: reading a segment selector into a register is always legal.
        unsafe {
            core::arch::asm!("mov {0:x}, ds", out(reg) ds, options(nomem, nostack, preserves_flags));
            core::arch::asm!("mov {0:x}, es", out(reg) es, options(nomem, nostack, preserves_flags));
        }
        (ds, es)
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { (0, 0) }
}

/// Load DS and ES on this CPU.
/// # SAFETY: each selector is null or names a present data descriptor whose
/// DPL admits RPL 3 — a selector a user thread held or the user data selector.
/// # C: O(1)
pub unsafe fn load(ds: u16, es: u16) {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    // SAFETY: caller guarantees both selectors are loadable data selectors.
    unsafe {
        core::arch::asm!("mov ds, {0:x}", in(reg) ds, options(nostack, preserves_flags));
        core::arch::asm!("mov es, {0:x}", in(reg) es, options(nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { let _ = (ds, es); }
}
