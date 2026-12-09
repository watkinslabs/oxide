// Hypervisor platform detection over synthetic CPUID.
use super::super::hypervisor::{detect, hyper_type, kvm_cpuid_base, HyperInit, HyperType};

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

fn vmware_with_kvm_at(kvm: Option<u32>) -> impl FnMut(u32, u32) -> (u32, u32, u32, u32) {
    let mut kvm_leaf = kvm.map(|base| kvm_at(base, 0));
    move |l, s| {
        if let Some(found) = kvm_leaf.as_mut() { let r = found(l, s); if r != (0, 0, 0, 0) { return r; } }
        if l == 0x4000_0000 { (0x4000_0010, u32::from_le_bytes(*b"VMwa"), u32::from_le_bytes(*b"reVM"), u32::from_le_bytes(*b"ware")) }
        else { (0, 0, 0, 0) }
    }
}

#[test]
fn vendor_priority_is_the_cpuid_base() {
    assert_eq!(hyper_type(true, vmware_with_kvm_at(None)), HyperType::Vmware);
    assert_eq!(hyper_type(true, kvm_at(0x4000_0000, 0)), HyperType::Kvm);
    // KVM behind another vendor's leaf outranks the base-leaf vendor.
    assert_eq!(hyper_type(true, vmware_with_kvm_at(Some(0x4000_0100))), HyperType::Kvm);
    assert_eq!(hyper_type(false, vmware_with_kvm_at(None)), HyperType::Native);
    let other = |l: u32, _| if l == 0x4000_0000 { (0x4000_0001, 1, 2, 3) } else { (0, 0, 0, 0) };
    assert_eq!(hyper_type(true, other), HyperType::Native);
}
