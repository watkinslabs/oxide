/// Disable maskable interrupts and return the previous RFLAGS.
/// # SAFETY: pair with restore on the same CPU. # C: O(1)
#[inline]
pub unsafe fn save_disable() -> u64 {
    let flags: u64;
    // SAFETY: the kernel caller runs at CPL0 and the pushes balance.
    unsafe { core::arch::asm!("pushfq", "pop {f}", "cli", f = out(reg) flags, options(preserves_flags)); }
    flags
}

/// Restore RFLAGS, including the interrupt mask.
/// # SAFETY: flags must come from a matching save on this CPU. # C: O(1)
#[inline]
pub unsafe fn restore(flags: u64) {
    // SAFETY: the supplied word was read from RFLAGS on this CPU.
    unsafe { core::arch::asm!("push {f}", "popfq", f = in(reg) flags); }
}
