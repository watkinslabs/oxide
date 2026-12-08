// CPUID primitive per `20§2.2`. Features and identification are read from
// the capability record (`cpucaps`); the raw instruction remains for the
// record's decoder, the xstate owner and per-CPU topology.

#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
use core::arch::asm;

/// `cpuid` with an explicit subleaf in ECX; returns (eax, ebx, ecx, edx).
/// # SAFETY: `cpuid` is unprivileged; no memory effects.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub(crate) unsafe fn cpuid_count(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
    let (a, b, c, d): (u32, u32, u32, u32);
    // SAFETY: cpuid reads CPU id registers; unprivileged, no memory effects.
    unsafe {
        asm!(
            "push rbx",
            "cpuid",
            "mov {b:e}, ebx",
            "pop rbx",
            inout("eax") leaf => a,
            b = out(reg) b,
            inout("ecx") sub => c,
            out("edx") d,
            options(nostack, preserves_flags),
        );
    }
    (a, b, c, d)
}

/// This CPU's initial APIC ID (the topology scan's), before the LAPIC is
/// mapped. # C: O(CPUID leaves)
pub fn initial_apic_id() -> u32 { crate::cpucaps::topology::initial_apicid_local() }

#[cfg(any(test, all(target_arch = "x86_64", target_os = "oxide-kernel")))]
const CPUID_MWAIT: u32 = 5;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "oxide-kernel")))]
const CPUID_MWAIT_EXTENSIONS: u32 = 1;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "oxide-kernel")))]
const CPUID_MWAIT_INTERRUPT_BREAK: u32 = 1 << 1;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "oxide-kernel")))]
const MWAIT_CSTATE_BITS: u32 = 4;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "oxide-kernel")))]
const MWAIT_CSTATE_MASK: u32 = 0xf;

/// Whether this CPU exposes the firmware-supplied MWAIT hint, including the
/// interrupt-break contract an IRQ-off idle path requires. # C: O(1)
pub fn acpi_mwait_supported(hint: u32) -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        let id = crate::cpucaps::ident();
        return mwait_supported_from_cpuid(id.max_basic, id.mwait.0, id.mwait.1, hint);
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { let _ = hint; false }
}

/// Pure MWAIT feature admission, shared by the runtime probe and hosted
/// regression tests. # C: O(1)
#[cfg(any(test, all(target_arch = "x86_64", target_os = "oxide-kernel")))]
fn mwait_supported_from_cpuid(max_leaf: u32, ecx: u32, edx: u32, hint: u32) -> bool {
    if max_leaf < CPUID_MWAIT
        || ecx & (CPUID_MWAIT_EXTENSIONS | CPUID_MWAIT_INTERRUPT_BREAK)
            != CPUID_MWAIT_EXTENSIONS | CPUID_MWAIT_INTERRUPT_BREAK
    {
        return false;
    }
    let cstate = (((hint >> MWAIT_CSTATE_BITS) & MWAIT_CSTATE_MASK) + 1) & MWAIT_CSTATE_MASK;
    ((edx >> (cstate * MWAIT_CSTATE_BITS)) & MWAIT_CSTATE_MASK) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mwait_requires_the_named_hint_substate_and_irq_wake_contract() {
        assert!(mwait_supported_from_cpuid(5, 3, 1 << 8, 0x10));
        assert!(!mwait_supported_from_cpuid(4, 3, 1 << 8, 0x10));
        assert!(!mwait_supported_from_cpuid(5, 1, 1 << 8, 0x10));
        assert!(!mwait_supported_from_cpuid(5, 3, 0, 0x10));
        assert!(!mwait_supported_from_cpuid(5, 3, 1 << 8, 0x20));
    }
}
