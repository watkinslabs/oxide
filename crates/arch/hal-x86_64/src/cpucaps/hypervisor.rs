// Hypervisor platform hooks the APIC selection consults (`20§2.2`). Pure
// over a CPUID reader; `platform()` reads the running CPU.
//
// Covered: KVM (signature at any 0x100-aligned base in 0x4000_0000..0x4001_0000,
// KVM_CPUID_FEATURES at base+1). Other hypervisors report no guarantees.

/// First and one-past-last candidate hypervisor CPUID base, and the stride.
const HYP_BASE_FIRST: u32 = 0x4000_0000;
const HYP_BASE_END: u32 = 0x4001_0000;
const HYP_BASE_STRIDE: u32 = 0x100;
/// KVM signature in EBX‖ECX‖EDX of the base leaf.
const KVM_SIGNATURE: &[u8; 12] = b"KVMKVMKVM\0\0\0";
/// Offset of the KVM feature leaf from the base.
const KVM_CPUID_FEATURES: u32 = 1;
/// KVM feature EAX bit: MSI address carries a 15-bit destination ID.
const KVM_FEATURE_MSI_EXT_DEST_ID: u32 = 1 << 15;

/// Guarantees the detected hypervisor gives the guest.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct HyperInit {
    /// x2APIC is usable without interrupt remapping.
    pub x2apic_available: bool,
    /// MSI destination IDs extend to 15 bits.
    pub msi_ext_dest_id: bool,
}

/// KVM CPUID base, or 0 when not running under KVM. `hypervisor_bit` is
/// CPUID.1:ECX[31]. # C: O(256)
pub fn kvm_cpuid_base(hypervisor_bit: bool, mut leaf: impl FnMut(u32, u32) -> (u32, u32, u32, u32)) -> u32 {
    if !hypervisor_bit { return 0; }
    let mut base = HYP_BASE_FIRST;
    while base < HYP_BASE_END {
        let (_, b, c, d) = leaf(base, 0);
        let mut sig = [0u8; 12];
        sig[0..4].copy_from_slice(&b.to_le_bytes());
        sig[4..8].copy_from_slice(&c.to_le_bytes());
        sig[8..12].copy_from_slice(&d.to_le_bytes());
        if &sig == KVM_SIGNATURE { return base; }
        base += HYP_BASE_STRIDE;
    }
    0
}

/// Platform guarantees from CPUID. # C: O(256)
pub fn detect(hypervisor_bit: bool, mut leaf: impl FnMut(u32, u32) -> (u32, u32, u32, u32)) -> HyperInit {
    let kvm = kvm_cpuid_base(hypervisor_bit, &mut leaf);
    if kvm == 0 { return HyperInit::default(); }
    let features = leaf(kvm + KVM_CPUID_FEATURES, 0).0;
    HyperInit { x2apic_available: true, msi_ext_dest_id: features & KVM_FEATURE_MSI_EXT_DEST_ID != 0 }
}

/// Guarantees of the platform this CPU runs on. # C: O(256)
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub fn platform() -> HyperInit {
    // SAFETY: `cpuid` is unprivileged with no memory effects.
    detect(super::has(super::feature::HYPERVISOR), |l, s| unsafe { crate::cpuid::cpuid_count(l, s) })
}
