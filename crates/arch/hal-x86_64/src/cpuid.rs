// CPUID feature/identification reads per `20§7`.
//
// Unprivileged at any CPL on x86_64. Vendor string (leaf 0) and
// brand string (leaves 0x80000002..0x80000004) are exposed for boot
// logging; richer feature decode rides alongside `cpuid_features` in
// a follow-up.

#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
use core::arch::asm;

/// Raw `cpuid` invocation; returns (eax, ebx, ecx, edx).
/// # SAFETY: `cpuid` is unprivileged; no memory effects.
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub(crate) unsafe fn cpuid(leaf: u32) -> (u32, u32, u32, u32) {
    let (a, b, c, d): (u32, u32, u32, u32);
    // SAFETY: `cpuid` reads CPU identification registers; no
    // privilege required, no memory effects, no flag changes.
    unsafe {
        asm!(
            "push rbx",
            "cpuid",
            "mov {b:e}, ebx",
            "pop rbx",
            inout("eax") leaf => a,
            b = out(reg) b,
            out("ecx") c,
            out("edx") d,
            options(nostack, preserves_flags),
        );
    }
    (a, b, c, d)
}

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
/// is available (caller then calibrates). Mirrors Linux
/// `native_calibrate_tsc` order — this is the x86 analogue of arm's
/// `CNTFRQ_EL0`: the value is provided, not measured.
///   1. Hypervisor leaf 0x4000_0010 EAX = TSC kHz (KVM/Hyper-V/VMware).
///   2. Leaf 0x15 (core-crystal): TSC_hz = crystal(ECX) * num(EBX)/den(EAX).
///   3. Leaf 0x16 EAX = base MHz (coarse fallback).
/// # C: O(1)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub fn tsc_khz_from_cpuid() -> u32 {
    // 1. Hypervisor-provided TSC kHz (the VM fast path). Leaf
    //    0x4000_0000 EAX = highest hypervisor leaf.
    // SAFETY: cpuid unprivileged, no memory effects.
    let (hyp_max, _, _, _) = unsafe { cpuid_count(0x4000_0000, 0) };
    if hyp_max >= 0x4000_0010 {
        // SAFETY: cpuid is unprivileged with no memory effects; leaf
        // 0x4000_0010 availability is gated by hyp_max read just above.
        let (tsc_khz, _apic_khz, _, _) = unsafe { cpuid_count(0x4000_0010, 0) };
        if tsc_khz != 0 { return tsc_khz; }
    }
    // Highest standard leaf.
    // SAFETY: cpuid is unprivileged with no memory effects; leaf 0 is
    // present on every 64-bit-capable CPU.
    let (max_std, _, _, _) = unsafe { cpuid_count(0, 0) };
    // 2. Core-crystal-clock ratio (leaf 0x15).
    if max_std >= 0x15 {
        // SAFETY: cpuid is unprivileged with no memory effects; leaf 0x15
        // availability is gated by max_std read just above.
        let (den, num, crystal_hz, _) = unsafe { cpuid_count(0x15, 0) };
        if den != 0 && num != 0 && crystal_hz != 0 {
            // TSC_hz = crystal_hz * num / den ; → kHz.
            let hz = (crystal_hz as u64).saturating_mul(num as u64) / den as u64;
            let khz = (hz / 1000) as u32;
            if khz != 0 { return khz; }
        }
    }
    // 3. Base frequency MHz (leaf 0x16).
    if max_std >= 0x16 {
        // SAFETY: cpuid is unprivileged with no memory effects; leaf 0x16
        // availability is gated by max_std read just above.
        let (base_mhz, _, _, _) = unsafe { cpuid_count(0x16, 0) };
        if base_mhz != 0 { return base_mhz.saturating_mul(1000); }
    }
    0
}

/// Vendor string from CPUID leaf 0 (`EBX|EDX|ECX` = 12 ASCII bytes).
/// # C: O(1)
pub fn vendor() -> [u8; 12] {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        let mut v = [0u8; 12];
        // SAFETY: leaf 0 always present on any 64-bit-capable CPU.
        let (_, b, c, d) = unsafe { cpuid(0) };
        v[0..4].copy_from_slice(&b.to_le_bytes());
        v[4..8].copy_from_slice(&d.to_le_bytes());
        v[8..12].copy_from_slice(&c.to_le_bytes());
        return v;
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { [0u8; 12] }
}

/// `(display_family, display_model, stepping)` from CPUID leaf 1 EAX, per
/// Intel SDM Vol 2A (the extended-family/model fold-in). `/proc/cpuinfo`.
/// # C: O(1)
pub fn family_model() -> (u32, u32, u32) {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        // SAFETY: leaf 1 is present on every 64-bit-capable CPU; cpuid is
        // unprivileged with no memory effects.
        let (a, _, _, _) = unsafe { cpuid(1) };
        let base_family = (a >> 8) & 0xf;
        let base_model  = (a >> 4) & 0xf;
        let stepping    = a & 0xf;
        let ext_family  = (a >> 20) & 0xff;
        let ext_model   = (a >> 16) & 0xf;
        let family = if base_family == 0xf { base_family + ext_family } else { base_family };
        let model  = if base_family == 0x6 || base_family == 0xf {
            (ext_model << 4) | base_model
        } else { base_model };
        return (family, model, stepping);
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { (0, 0, 0) }
}

/// Brand string from CPUID leaves 0x80000002..0x80000004 (48 bytes
/// ASCII, NUL-padded). `0` if extended leaves are unsupported.
/// # C: O(1)
pub fn brand() -> [u8; 48] {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        let mut buf = [0u8; 48];
        // Probe support: leaf 0x80000000 returns the highest extended
        // leaf in EAX. Need ≥ 0x80000004 for the brand string.
        // SAFETY: cpuid is unprivileged at any CPL with no memory effects; leaf 0x80000000 is safe to query on any 64-bit CPU.
        let (max_ext, _, _, _) = unsafe { cpuid(0x8000_0000) };
        if max_ext >= 0x8000_0004 {
            for (i, leaf) in (0x8000_0002u32..=0x8000_0004u32).enumerate() {
                // SAFETY: extended leaf support probed above; cpuid has no memory effect or privilege requirement.
                let (a, b, c, d) = unsafe { cpuid(leaf) };
                let off = i * 16;
                buf[off..off + 4].copy_from_slice(&a.to_le_bytes());
                buf[off + 4..off + 8].copy_from_slice(&b.to_le_bytes());
                buf[off + 8..off + 12].copy_from_slice(&c.to_le_bytes());
                buf[off + 12..off + 16].copy_from_slice(&d.to_le_bytes());
            }
        }
        return buf;
    }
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
        // SAFETY: CPUID leaf zero is available on every x86_64 CPU.
        let (max, _, _, _) = unsafe { cpuid(0) };
        if max < CPUID_MWAIT { return false; }
        // SAFETY: the maximum-leaf query admitted leaf five.
        let (_, _, ecx, edx) = unsafe { cpuid(CPUID_MWAIT) };
        return mwait_supported_from_cpuid(max, ecx, edx, hint);
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { let _ = hint; false }
}

/// True when the CPU is virtualized and port idle does not need an extra
/// chipset-settle read. # C: O(1)
pub fn hypervisor_present() -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
    {
        // SAFETY: leaf one exists on every x86_64 CPU.
        let (_, _, ecx, _) = unsafe { cpuid(1) };
        return ecx & (1 << 31) != 0;
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "oxide-kernel")))]
    { false }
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
    fn mwait_requires_the_named_hint_substate_and_irq_wake_contract() {
        assert!(mwait_supported_from_cpuid(5, 3, 1 << 8, 0x10));
        assert!(!mwait_supported_from_cpuid(4, 3, 1 << 8, 0x10));
        assert!(!mwait_supported_from_cpuid(5, 1, 1 << 8, 0x10));
        assert!(!mwait_supported_from_cpuid(5, 3, 0, 0x10));
        assert!(!mwait_supported_from_cpuid(5, 3, 1 << 8, 0x20));
    }
}
