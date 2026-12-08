// CPUID primitives and identification accessors per `20§2.2`. Features and
// identification come from the capability record (`cpucaps`); the raw
// instruction remains for the record's decoder and per-CPU topology.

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

/// Decode this CPU's full initial APIC ID, including x2APIC topologies.
#[cfg(any(test, all(target_arch = "x86_64", target_os = "oxide-kernel")))]
fn initial_apic_id_from(mut leaf: impl FnMut(u32) -> (u32, u32, u32, u32)) -> u32 {
    let basic = leaf(0).0;
    let extended = leaf(0x8000_0000).0;
    for (limit, level) in [(basic, 0x1f), (extended, 0x8000_0026), (basic, 0xb)] {
        if limit >= level {
            let (_, count, kind, apic) = leaf(level);
            if count & 0xffff != 0 && kind & 0xff00 != 0 { return apic; }
        }
    }
    if extended >= 0x8000_001e && leaf(0x8000_0001).2 & (1 << 22) != 0 {
        return leaf(0x8000_001e).0;
    }
    leaf(1).1 >> 24
}

/// Boot CPU's initial local-APIC identity before the LAPIC is mapped.
/// # C: O(1)
pub fn initial_apic_id() -> u32 {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        // SAFETY: CPUID with subleaf zero is unprivileged. Probe advertised
        // limits before consuming a topology leaf.
        initial_apic_id_from(|leaf| unsafe { cpuid_count(leaf, 0) })
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { 0 }
}

/// TSC frequency in kHz from an AUTHORITATIVE CPUID source, or 0 if none
/// is available (caller then calibrates) — the x86 analogue of arm's
/// `CNTFRQ_EL0`. Order: hypervisor timing leaf, core-crystal ratio (leaf
/// 0x15), base frequency (leaf 0x16). Reads the capability record.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub fn tsc_khz_from_cpuid() -> u32 { tsc_khz_from(crate::cpucaps::ident()) }

/// Pure TSC-kHz selection over a decoded record. # C: O(1)
#[cfg(any(test, all(target_arch = "x86_64", target_os = "oxide-kernel")))]
pub fn tsc_khz_from(id: &crate::cpucaps::CpuIdent) -> u32 {
    if id.hyp_tsc_khz != 0 { return id.hyp_tsc_khz; }
    let (den, num, crystal_hz) = id.tsc_ratio;
    if den != 0 && num != 0 && crystal_hz != 0 {
        let khz = ((crystal_hz as u64).saturating_mul(num as u64) / den as u64 / 1000) as u32;
        if khz != 0 { return khz; }
    }
    id.base_mhz.saturating_mul(1000)
}

/// Vendor string from CPUID leaf 0 (`EBX|EDX|ECX` = 12 ASCII bytes).
/// # C: O(1)
pub fn vendor() -> [u8; 12] {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    { return crate::cpucaps::ident().vendor_id; }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { [0u8; 12] }
}

/// `(display_family, display_model, stepping)` per Intel SDM Vol 2A (the
/// extended-family/model fold-in). `/proc/cpuinfo`.
/// # C: O(1)
pub fn family_model() -> (u32, u32, u32) {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    { let id = crate::cpucaps::ident(); return (id.family, id.model, id.stepping); }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { (0, 0, 0) }
}

/// Brand string from CPUID leaves 0x80000002..0x80000004 (48 bytes
/// ASCII, NUL-padded). `0` if extended leaves are unsupported.
/// # C: O(1)
pub fn brand() -> [u8; 48] {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    { return crate::cpucaps::ident().brand; }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { [0u8; 48] }
}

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

/// True when the CPU is virtualized and port idle does not need an extra
/// chipset-settle read. # C: O(1)
pub fn hypervisor_present() -> bool { crate::cpucaps::has(crate::cpucaps::feature::HYPERVISOR) }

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
    fn vendor_returns_zeros_on_host() {
        // Host fallback path emits a zero buffer.
        assert_eq!(vendor(), [0u8; 12]);
    }

    #[test]
    fn brand_returns_zeros_on_host() {
        assert_eq!(brand(), [0u8; 48]);
    }

    #[test]
    fn initial_apic_id_preserves_extended_ids_and_skips_empty_leaves() {
        for source in [0x1f, 0x8000_0026, 0xb, 0x8000_001e, 1] {
            let id = initial_apic_id_from(|leaf| match leaf {
                0 => (0x1f, 0, 0, 0),
                0x8000_0000 => (0x8000_0026, 0, 0, 0),
                1 => (0, 0x7a00_0000, 0, 0),
                0x8000_0001 if source == 0x8000_001e => (0, 0, 1 << 22, 0),
                0x8000_001e => (0x1234, 0, 0, 0),
                v if v == source => (0, 1, 0x100, 0x1234),
                0x1f => (0, 0x10000, 0x100, 0xdeed),
                _ => (0, 0, 0, 0),
            });
            assert_eq!(id, if source == 1 { 0x7a } else { 0x1234 });
        }
    }

    #[test]
    fn tsc_khz_prefers_hypervisor_then_crystal_then_base() {
        let mut id = crate::cpucaps::CpuIdent::EMPTY;
        assert_eq!(tsc_khz_from(&id), 0);
        id.base_mhz = 2100;
        assert_eq!(tsc_khz_from(&id), 2_100_000);
        id.tsc_ratio = (2, 176, 24_000_000);
        assert_eq!(tsc_khz_from(&id), 2_112_000);
        id.hyp_tsc_khz = 2_995_200;
        assert_eq!(tsc_khz_from(&id), 2_995_200);
    }

    #[test]
    fn mwait_requires_the_named_hint_substate_and_irq_wake_contract() {
        assert!(mwait_supported_from_cpuid(5, 3, 1 << 8, 0x10));
        assert!(!mwait_supported_from_cpuid(4, 3, 1 << 8, 0x10));
        assert!(!mwait_supported_from_cpuid(5, 1, 1 << 8, 0x10));
        assert!(!mwait_supported_from_cpuid(5, 3, 0, 0x10));
        assert!(!mwait_supported_from_cpuid(5, 3, 1 << 8, 0x20));
    }
}
