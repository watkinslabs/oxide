// Vendor ops table: selection by identification string, and the pipeline
// running only the selected device's hooks (`20§2.4`).

use super::super::decode::CpuCaps;
use super::super::bugs::BUG_SYSRET_SS_ATTRS;
use super::super::feature::*;
use super::super::identify::identify;
use super::super::probe::Probe;
use super::super::vendor::{cpu_dev, dev_of, vendor_of, CPU_DEVS, DEFAULT_DEV};
use crate::msr as m;

/// MSR file answering a fixed set of registers.
struct Msrs(&'static [(u32, u64)]);

impl Probe for Msrs {
    fn rdmsr(&mut self, r: u32) -> Option<u64> { self.0.iter().find(|(k, _)| *k == r).map(|(_, v)| *v) }
    fn wrmsr(&mut self, r: u32, _: u64) -> bool { self.0.iter().any(|(k, _)| *k == r) }
    fn cpuid(&mut self, _: u32, _: u32) -> (u32, u32, u32, u32) { (0, 0, 0, 0) }
    fn null_seg_clears_base(&mut self) -> bool { false }
    fn set_misc_shadow(&mut self, _: u64) {}
}

fn cpu(vendor_id: &[u8; 12], family: u32, model: u32, feats: &[Feature]) -> CpuCaps {
    let mut c = CpuCaps::default();
    c.id.vendor_id = *vendor_id; c.id.vendor = vendor_of(vendor_id); c.id.family = family; c.id.model = model;
    for f in feats { c.set(*f); }
    c
}

#[test]
fn identification_string_selects_one_device() {
    for (s, v) in [(b"GenuineIntel", Vendor::Intel), (b"AuthenticAMD", Vendor::Amd), (b"AMDisbetter!", Vendor::Amd),
                   (b"HygonGenuine", Vendor::Hygon), (b"  Shanghai  ", Vendor::Zhaoxin), (b"CentaurHauls", Vendor::Centaur)] {
        assert_eq!(cpu_dev(s).vendor, v);
        assert!(core::ptr::eq(cpu_dev(s), dev_of(v)), "string and recorded vendor must name the same device");
    }
    assert!(core::ptr::eq(cpu_dev(b"KVMKVMKVM\0\0\0"), &DEFAULT_DEV));
    assert!(core::ptr::eq(dev_of(Vendor::Unknown), &DEFAULT_DEV));
}

#[test]
fn every_vendor_has_exactly_one_device() {
    for (i, a) in CPU_DEVS.iter().enumerate() {
        assert!(CPU_DEVS[i + 1..].iter().all(|b| b.vendor != a.vendor), "{:?} listed twice", a.vendor);
        for s in a.ident { assert_eq!(CPU_DEVS.iter().filter(|d| d.ident.contains(s)).count(), 1); }
    }
}

#[test]
fn cpuid_faulting_is_a_capability_set_by_vendor_init() {
    // Intel: enumerated by PLATFORM_INFO once MISC_FEATURES_ENABLES exists.
    let mut c = cpu(b"GenuineIntel", 6, 0x55, &[]);
    identify(&mut c, &mut Msrs(&[(m::MISC_FEATURES_ENABLES, 0), (m::MSR_PLATFORM_INFO, m::PLATFORM_INFO_CPUID_FAULT)]), true, false);
    assert!(c.has(CPUID_FAULT));
    let mut c = cpu(b"GenuineIntel", 6, 0x55, &[]);
    identify(&mut c, &mut Msrs(&[(m::MSR_PLATFORM_INFO, m::PLATFORM_INFO_CPUID_FAULT)]), true, false);
    assert!(!c.has(CPUID_FAULT), "no arming MSR, no capability");
    // AMD: GP_ON_USER_CPUID.
    let mut c = cpu(b"AuthenticAMD", 0x19, 0x11, &[GP_ON_USER_CPUID]);
    identify(&mut c, &mut Msrs(&[]), true, false);
    assert!(c.has(CPUID_FAULT));
    // The same enumeration on another vendor arms nothing.
    let mut c = cpu(b"HygonGenuine", 0x18, 0, &[GP_ON_USER_CPUID]);
    identify(&mut c, &mut Msrs(&[(m::MSR_PLATFORM_INFO, m::PLATFORM_INFO_CPUID_FAULT)]), true, false);
    assert!(!c.has(CPUID_FAULT));
}

#[test]
fn pipeline_runs_only_the_selected_vendor_hooks() {
    // Hygon reads its patch level but takes none of AMD's init errata.
    let mut c = cpu(b"HygonGenuine", 0x18, 0, &[]);
    identify(&mut c, &mut Msrs(&[(m::UCODE_REV, 0x0a00_1234)]), true, false);
    assert_eq!(c.id.microcode, 0x0a00_1234);
    assert!(!c.has(ZEN) && !c.has(BUG_SYSRET_SS_ATTRS));
    // The AMD device on the same family applies them.
    let mut a = cpu(b"AuthenticAMD", 0x17, 0x31, &[]);
    identify(&mut a, &mut Msrs(&[]), true, false);
    assert!(a.has(ZEN) && a.has(ZEN2) && a.has(BUG_SYSRET_SS_ATTRS));
    // Invariant TSC is a vendor early step, absent for an unknown vendor.
    for (s, want) in [(b"GenuineIntel", true), (b"AuthenticAMD", true), (b"HygonGenuine", true),
                      (b"  Shanghai  ", true), (b"CentaurHauls", true), (b"KVMKVMKVM\0\0\0", false)] {
        let mut c = cpu(s, 6, 0, &[]);
        c.id.x86_power = super::super::vendor::POWER_INVARIANT_TSC;
        identify(&mut c, &mut Msrs(&[]), true, false);
        assert_eq!(c.has(CONSTANT_TSC) && c.has(NONSTOP_TSC), want, "{:?}", core::str::from_utf8(s));
    }
}

#[test]
fn pipeline_carries_no_vendor_test() {
    // Vendor selection happens once in `vendor`; the pipeline dispatches
    // through the selected `CpuDev` and never names a vendor.
    let src = include_str!("../identify.rs");
    assert!(!src.contains("Vendor::"), "identify.rs tests a vendor directly");
    let dec = include_str!("../decode.rs");
    assert!(!dec.contains("Vendor::Intel") && !dec.contains("Vendor::Amd"), "decode.rs tests a vendor directly");
}
