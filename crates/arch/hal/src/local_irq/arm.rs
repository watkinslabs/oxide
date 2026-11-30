/// Mask IRQs and return the previous DAIF.
/// # SAFETY: pair with restore on the same CPU. # C: O(1)
#[inline]
pub unsafe fn save_disable() -> u64 {
    let flags: u64;
    // SAFETY: the kernel caller runs at EL1 and may read and mask DAIF.
    unsafe { core::arch::asm!("mrs {f}, daif", "msr daifset, #2", f = out(reg) flags, options(nostack, preserves_flags)); }
    flags
}

/// Restore the saved exception masks.
/// # SAFETY: flags must come from a matching save on this CPU. # C: O(1)
#[inline]
pub unsafe fn restore(flags: u64) {
    // SAFETY: the supplied DAIF value was read on this CPU at EL1.
    unsafe { core::arch::asm!("msr daif, {f}", f = in(reg) flags, options(nostack, preserves_flags)); }
}
