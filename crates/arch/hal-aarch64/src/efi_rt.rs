// EFI runtime-services call context (aarch64).
//
// Firmware runs at EL1 on the runtime page table, which occupies TTBR0_EL1 in
// place of the interrupted task's user half; TTBR1_EL1 (kernel, stack,
// arguments) stays live. Local IRQs are masked for the call so nothing can
// schedule or touch user memory through the swapped table, and the
// interrupted context's FP/SIMD registers are preserved because firmware may
// use them. The full local TLB flush on both switches drops every runtime
// translation, global or not, before the user half returns.

#![cfg(all(target_arch = "aarch64", target_os = "oxide-kernel"))]

use crate::fpu::{fpu_restore, fpu_save, FpuStateAArch64};

/// CPACR_EL1.FPEN: no FP/SIMD trap at EL0 or EL1.
const CPACR_FPEN: u64 = 0x3 << 20;

/// Install `root_pa` as TTBR0_EL1 and flush this CPU's TLB.
/// # SAFETY: `root_pa` is a live L0 table or the saved prior TTBR0 value.
unsafe fn load_ttbr0(root_pa: u64) {
    // SAFETY: privileged TTBR0_EL1 write at EL1 with IRQs masked by the caller;
    // dsb publishes prior table writes, tlbi+dsb+isb retire stale translations.
    unsafe {
        core::arch::asm!(
            "dsb ishst", "msr ttbr0_el1, {pa}", "isb", "tlbi vmalle1", "dsb nsh", "isb",
            pa = in(reg) root_pa, options(nostack, preserves_flags),
        );
    }
}

/// Run `f` (a firmware call) on the runtime page table `root_pa`.
/// # SAFETY: `root_pa` maps every runtime region `f` touches; `f` calls only
/// firmware entry points reachable through that table.
/// # C: O(f) + two local TLB flushes
/// # Ctx: any task context; masks IRQs for the duration
pub unsafe fn call<R>(root_pa: u64, f: impl FnOnce() -> R) -> R {
    // SAFETY: paired with the restore below on this CPU.
    let daif = unsafe { hal::local_irq::save_disable() };
    let cpacr: u64;
    // SAFETY: EL1 read-modify-write of CPACR_EL1 enabling FP/SIMD; restored below.
    unsafe {
        core::arch::asm!("mrs {c}, cpacr_el1", c = out(reg) cpacr, options(nostack, preserves_flags));
        core::arch::asm!("msr cpacr_el1, {c}", "isb", c = in(reg) cpacr | CPACR_FPEN, options(nostack, preserves_flags));
    }
    let mut fp = FpuStateAArch64::zeroed();
    // SAFETY: FP/SIMD enabled above; `fp` is an aligned local save area.
    unsafe { fpu_save(&mut fp); }
    let prev = crate::regs::read_ttbr0_el1();
    // SAFETY: caller contract on `root_pa`.
    unsafe { load_ttbr0(root_pa); }
    let r = f();
    // SAFETY: `prev` is this CPU's TTBR0_EL1 value from before the switch.
    unsafe { load_ttbr0(prev); }
    // SAFETY: restores the registers saved above, then the prior FP trap state
    // and IRQ mask on this CPU.
    unsafe {
        fpu_restore(&fp);
        core::arch::asm!("msr cpacr_el1, {c}", "isb", c = in(reg) cpacr, options(nostack, preserves_flags));
        hal::local_irq::restore(daif);
    }
    r
}
