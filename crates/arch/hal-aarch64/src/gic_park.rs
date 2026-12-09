// Fatal-park quiesce of this PE's GIC CPU interface.
//
// A parked PE masks DAIF and never acknowledges again, but WFI wake-up is not
// gated by DAIF (ARM ARM D1): a pending periodic timer would make every WFI
// return at once and turn the park into a 100 % spin. Disabling the CPU
// interface's signalling stops that. The interface is the system-register one
// when the PE implements it and has it enabled, else the memory-mapped one the
// interrupt-controller driver published; touching `ICC_*` registers on a PE
// without them is itself an undefined-instruction fault.

use core::sync::atomic::{AtomicU64, Ordering};

/// `ID_AA64PFR0_EL1.GIC`: nonzero = system-register CPU interface implemented.
const PFR0_GIC_SHIFT: u32 = 24;
const PFR0_GIC_MASK: u64 = 0xF;
/// `ICC_SRE_EL1.SRE`: the system-register interface is in use at EL1.
const ICC_SRE_SRE: u64 = 1;
/// `GICC_CTLR` signalling enable.
const GICC_CTLR_ENABLE: u32 = 1;

/// Kernel VA of the memory-mapped `GICC_CTLR`; 0 = none (system-register model).
static GICC_CTLR_VA: AtomicU64 = AtomicU64::new(0);

/// Publish the memory-mapped CPU interface the park path disables. # C: O(1)
pub fn set_mmio_cpu_interface(gicc_va: u64) { GICC_CTLR_VA.store(gicc_va, Ordering::Release); }

/// Whether this PE implements the system-register CPU interface and has it
/// enabled at EL1. # C: O(1)
pub fn sysreg_cpu_interface() -> bool {
    if (crate::cpuid::id_aa64pfr0_el1() >> PFR0_GIC_SHIFT) & PFR0_GIC_MASK == 0 { return false; }
    let sre: u64;
    // SAFETY: ICC_SRE_EL1 is accessible at EL1 whenever ID_AA64PFR0_EL1.GIC
    // reports the system-register interface, checked just above; pure read.
    unsafe { core::arch::asm!("mrs {v}, s3_0_c12_c12_5", v = out(reg) sre, options(nomem, nostack, preserves_flags)); }
    sre & ICC_SRE_SRE != 0
}

/// Stop this PE's GIC CPU interface from signalling interrupts. Called by the
/// fatal-fault and bad-stack park paths before their WFI loop. # C: O(1)
#[no_mangle]
pub extern "C" fn oxide_gic_park_quiesce() {
    if sysreg_cpu_interface() {
        // SAFETY: ICC_IGRPEN1_EL1 exists and is enabled at EL1 (checked);
        // clearing it disables this PE's Group-1 delivery.
        unsafe { core::arch::asm!("msr s3_0_c12_c12_7, xzr", "isb", options(nomem, nostack, preserves_flags)); }
        return;
    }
    let va = GICC_CTLR_VA.load(Ordering::Acquire);
    if va == 0 { return; }
    // SAFETY: `va` is the Device-mapped banked GICC_CTLR the interrupt driver
    // published; clearing Enable is this PE's own CPU-interface state.
    unsafe {
        let ctlr = va as *mut u32;
        ctlr.write_volatile(ctlr.read_volatile() & !GICC_CTLR_ENABLE);
        core::arch::asm!("dsb sy", "isb", options(nomem, nostack, preserves_flags));
    }
}
