// Hypervisor platform detection over synthetic CPUID.
use super::super::hypervisor::{detect, kvm_cpuid_base, HyperInit};

/// KVM signature words (EBX, ECX, EDX) at `base`, feature EAX at base+1.
fn kvm_at(base: u32, features: u32) -> impl FnMut(u32, u32) -> (u32, u32, u32, u32) {
    move |l, _| {
        if l == base { (base + 1, u32::from_le_bytes(*b"KVMK"), u32::from_le_bytes(*b"VMKV"), u32::from_le_bytes(*b"M\0\0\0")) }
        else if l == base + 1 { (features, 0, 0, 0) }
        else { (0, 0, 0, 0) }
    }
}

#[test]
fn kvm_found_at_first_or_shifted_base() {
    assert_eq!(kvm_cpuid_base(true, kvm_at(0x4000_0000, 0)), 0x4000_0000);
    // Hyper-V enlightenments occupy 0x4000_0000; KVM sits at 0x4000_0100.
    assert_eq!(kvm_cpuid_base(true, kvm_at(0x4000_0100, 0)), 0x4000_0100);
}

#[test]
fn bare_metal_and_foreign_hypervisors_give_no_guarantee() {
    assert_eq!(detect(false, kvm_at(0x4000_0000, 1 << 15)), HyperInit::default());
    let other = |l: u32, _| if l == 0x4000_0000 { (0x4000_0001, 1, 2, 3) } else { (0, 0, 0, 0) };
    assert_eq!(detect(true, other), HyperInit::default());
}

#[test]
fn kvm_guarantees_x2apic_and_reports_ext_dest_id() {
    assert_eq!(detect(true, kvm_at(0x4000_0000, 0)), HyperInit { x2apic_available: true, msi_ext_dest_id: false });
    assert_eq!(detect(true, kvm_at(0x4000_0000, 1 << 15)), HyperInit { x2apic_available: true, msi_ext_dest_id: true });
}
