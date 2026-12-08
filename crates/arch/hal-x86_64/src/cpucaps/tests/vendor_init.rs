// Vendor init hook bodies (`20§2.4`): Intel TSC model rules, fast strings,
// MISC_FEATURES_ENABLES shadow, TSX control; Centaur/Zhaoxin TSC rules and
// PadLock enables. A recording probe stands in for the MSR file.

extern crate std;
use std::vec::Vec;

use super::super::decode::CpuCaps;
use super::super::bugs::{arch_cap as ac, BUG_TAA};
use super::super::feature::*;
use super::super::identify::identify;
use super::super::probe::Probe;
use super::super::vendor::vendor_of;
use super::super::{centaur, intel, tsx, zhaoxin};
use crate::msr as m;

/// MSR file with write log, CPUID answers and the shadow the init installs.
#[derive(Default)]
struct Rec { msrs: Vec<(u32, u64)>, writes: Vec<(u32, u64)>, cpuid: Vec<((u32, u32), (u32, u32, u32, u32))>, shadow: Option<u64> }

impl Rec {
    fn with(msrs: &[(u32, u64)]) -> Rec { Rec { msrs: msrs.to_vec(), ..Default::default() } }
    fn msr(&self, r: u32) -> Option<u64> { self.msrs.iter().rev().find(|(k, _)| *k == r).map(|(_, v)| *v) }
}

impl Probe for Rec {
    fn rdmsr(&mut self, r: u32) -> Option<u64> { self.msr(r) }
    fn wrmsr(&mut self, r: u32, v: u64) -> bool {
        if self.msr(r).is_none() { return false; }
        self.writes.push((r, v)); self.msrs.push((r, v)); true
    }
    fn cpuid(&mut self, l: u32, s: u32) -> (u32, u32, u32, u32) {
        self.cpuid.iter().find(|(k, _)| *k == (l, s)).map_or((0, 0, 0, 0), |(_, v)| *v)
    }
    fn null_seg_clears_base(&mut self) -> bool { false }
    fn set_misc_shadow(&mut self, v: u64) { self.shadow = Some(v); }
}

fn cpu(vendor_id: &[u8; 12], family: u32, model: u32, feats: &[Feature]) -> CpuCaps {
    let mut c = CpuCaps::default();
    c.id.vendor_id = *vendor_id; c.id.vendor = vendor_of(vendor_id); c.id.family = family; c.id.model = model;
    for f in feats { c.set(*f); }
    c
}

fn intel_tsc(family: u32, model: u32, power: u32) -> (bool, bool) {
    let mut c = cpu(b"GenuineIntel", family, model, &[]);
    c.id.x86_power = power;
    intel::early_tsc(&mut c);
    (c.has(CONSTANT_TSC), c.has(NONSTOP_TSC))
}

#[test]
fn intel_constant_tsc_model_rule() {
    // Without the invariant bit: Prescott..Cedarmill and Yonah..Ivy Bridge.
    for (f, mo) in [(15, 3), (15, 6), (6, 0x0e), (6, 0x2a), (6, 0x3a)] { assert_eq!(intel_tsc(f, mo, 0), (true, false), "{f}/{mo:#x}"); }
    for (f, mo) in [(15, 2), (15, 7), (6, 0x0d), (6, 0x3c), (6, 0x55)] { assert_eq!(intel_tsc(f, mo, 0), (false, false), "{f}/{mo:#x}"); }
    // The invariant bit gives both, whatever the model.
    assert_eq!(intel_tsc(6, 0x55, 1 << 8), (true, true));
    // Penwell keeps its TSC across S3.
    let mut c = cpu(b"GenuineIntel", 6, 0x27, &[]);
    intel::early_tsc(&mut c);
    assert!(c.has(NONSTOP_TSC_S3));
}

#[test]
fn intel_early_fast_strings_and_pat() {
    let early = |model: u32, misc: Option<u64>| {
        let mut c = cpu(b"GenuineIntel", 6, model, &[ERMS, PAT]);
        let mut p = Rec::with(&misc.map(|v| [(m::IA32_MISC_ENABLE, v)]).unwrap_or([(0, 0)]));
        intel::early(&mut c, &mut p);
        c
    };
    let c = early(0x55, Some(m::MISC_ENABLE_FAST_STRING));
    assert!(c.has(REP_GOOD) && c.has(ERMS) && c.has(PAT));
    let c = early(0x55, Some(0));
    assert!(!c.has(REP_GOOD) && !c.has(ERMS), "firmware-disabled fast strings withdraw ERMS");
    // Pentium Pro..Yonah: PAT erratum.
    assert!(!early(0x0d, Some(m::MISC_ENABLE_FAST_STRING)).has(PAT));
    assert!(early(0x0f, Some(m::MISC_ENABLE_FAST_STRING)).has(PAT));
}

#[test]
fn intel_misc_features_reset_through_the_shadow() {
    // Firmware left CPUID faulting armed: init resets shadow and MSR to 0.
    let mut c = cpu(b"GenuineIntel", 6, 0x55, &[]);
    let mut p = Rec::with(&[(m::MISC_FEATURES_ENABLES, m::MISC_FEATURES_ENABLES_CPUID_FAULT), (m::MSR_PLATFORM_INFO, m::PLATFORM_INFO_CPUID_FAULT)]);
    intel::init(&mut c, &mut p, false);
    assert_eq!(p.shadow, Some(0));
    assert_eq!(p.writes.iter().filter(|(r, _)| *r == m::MISC_FEATURES_ENABLES).collect::<Vec<_>>(), [&(m::MISC_FEATURES_ENABLES, 0)]);
    assert!(c.has(CPUID_FAULT) && !c.has(RING3MWAIT));
    // Knights Landing: ring-3 MWAIT enabled through the shadow.
    let mut c = cpu(b"GenuineIntel", 6, 0x57, &[]);
    let mut p = Rec::with(&[(m::MISC_FEATURES_ENABLES, 0)]);
    intel::init(&mut c, &mut p, false);
    assert_eq!(p.shadow, Some(m::MISC_FEATURES_ENABLES_RING3MWAIT));
    assert_eq!(p.msr(m::MISC_FEATURES_ENABLES), Some(m::MISC_FEATURES_ENABLES_RING3MWAIT));
    assert!(c.has(RING3MWAIT) && !c.has(CPUID_FAULT));
    // No MSR: no shadow, no capability.
    let mut c = cpu(b"GenuineIntel", 6, 0x57, &[]);
    let mut p = Rec::with(&[(m::MSR_PLATFORM_INFO, m::PLATFORM_INFO_CPUID_FAULT)]);
    intel::init(&mut c, &mut p, false);
    assert_eq!(p.shadow, None);
    assert!(!c.has(CPUID_FAULT) && !c.has(RING3MWAIT));
}

#[test]
fn cpuid_fault_toggle_edits_the_per_cpu_shadow() {
    use crate::cpuid_fault::{misc_features_shadow, misc_features_with_fault, set_misc_features_shadow};
    let r3 = m::MISC_FEATURES_ENABLES_RING3MWAIT;
    assert_eq!(misc_features_with_fault(r3, true), r3 | m::MISC_FEATURES_ENABLES_CPUID_FAULT);
    assert_eq!(misc_features_with_fault(r3 | m::MISC_FEATURES_ENABLES_CPUID_FAULT, false), r3);
    set_misc_features_shadow(7, r3);
    set_misc_features_shadow(8, 0);
    assert_eq!((misc_features_shadow(7), misc_features_shadow(8)), (r3, 0), "one shadow per CPU");
    assert_eq!(misc_features_shadow(u32::MAX), 0);
}

#[test]
fn intel_init_perfmon_and_debug_store() {
    let mut c = cpu(b"GenuineIntel", 6, 0x55, &[DS]);
    c.id.max_basic = 0x16;
    let mut p = Rec::with(&[(m::IA32_MISC_ENABLE, m::MISC_ENABLE_PEBS_UNAVAIL)]);
    p.cpuid.push(((0x0a, 0), (0x0000_0804, 0, 0, 0)));
    intel::init(&mut c, &mut p, false);
    assert!(c.has(ARCH_PERFMON) && c.has(BTS) && !c.has(PEBS));
}

#[test]
fn centaur_and_zhaoxin_tsc_rules() {
    for (f, mo, want) in [(6, 0x0f, true), (6, 0x0e, false), (7, 0, true)] {
        let mut c = cpu(b"CentaurHauls", f, mo, &[]);
        centaur::early(&mut c, &mut Rec::default());
        assert_eq!(c.has(CONSTANT_TSC), want, "centaur {f}/{mo:#x}");
    }
    for (f, want) in [(6, true), (5, false)] {
        let mut c = cpu(b"  Shanghai  ", f, 0, &[]);
        zhaoxin::early(&mut c, &mut Rec::default());
        assert_eq!(c.has(CONSTANT_TSC), want, "zhaoxin {f}");
    }
}

#[test]
fn padlock_units_enabled_and_recorded() {
    let units = centaur::ACE_PRESENT | centaur::RNG_PRESENT;
    let probe = |msrs: &[(u32, u64)]| {
        let mut p = Rec::with(msrs);
        p.cpuid.push(((centaur::CPUID_CENTAUR_MAX, 0), (centaur::CPUID_CENTAUR_FEATURES, 0, 0, 0)));
        p.cpuid.push(((centaur::CPUID_CENTAUR_FEATURES, 0), (0, 0, 0, units)));
        p
    };
    let mut c = cpu(b"CentaurHauls", 6, 0x0f, &[]);
    let mut p = probe(&[(m::VIA_FCR, 0), (m::VIA_RNG, 0)]);
    centaur::init(&mut c, &mut p, false);
    assert_eq!((p.msr(m::VIA_FCR), p.msr(m::VIA_RNG)), (Some(m::VIA_FCR_ACE), Some(m::VIA_RNG_ENABLE)));
    assert!(c.has(XSTORE) && c.has(XCRYPT) && c.has(REP_GOOD) && c.has(LFENCE_RDTSC) && c.has(CONSTANT_TSC));
    let mut c = cpu(b"  Shanghai  ", 7, 0x1b, &[]);
    let mut p = probe(&[(m::ZHAOXIN_FCR57, 0)]);
    zhaoxin::init(&mut c, &mut p, false);
    assert_eq!(p.msr(m::ZHAOXIN_FCR57), Some(m::ZHAOXIN_FCR57_ACE | m::ZHAOXIN_FCR57_RNG));
    assert!(c.has(XSTORE) && c.has(REP_GOOD) && c.has(LFENCE_RDTSC));
    // Already enabled: no write.
    assert!(!centaur::needs_enable(centaur::ACE_PRESENT | centaur::ACE_ENABLED, centaur::ACE_PRESENT, centaur::ACE_ENABLED));
}

#[test]
fn tsx_auto_disables_on_taa_and_enables_otherwise() {
    use tsx::{resolve, TsxMode, TsxState};
    assert_eq!(resolve(TsxMode::Auto, true), TsxState::Disable);
    assert_eq!(resolve(TsxMode::Auto, false), TsxState::Enable);
    let run = |taa: bool| {
        let mut c = cpu(b"GenuineIntel", 6, 0x55, &[RTM, HLE]);
        if taa { c.set(BUG_TAA); }
        c.id.arch_cap = ac::TSX_CTRL_MSR;
        let mut p = Rec::with(&[(m::IA32_TSX_CTRL, 0)]);
        let st = tsx::boot(&mut c, &mut p, TsxMode::Auto);
        (st, c, p.msr(m::IA32_TSX_CTRL))
    };
    let (st, c, ctrl) = run(true);
    assert_eq!((st, ctrl), (TsxState::Disable, Some(m::TSX_CTRL_RTM_DISABLE | m::TSX_CTRL_CPUID_CLEAR)));
    assert!(!c.has(RTM) && !c.has(HLE) && c.has(MSR_TSX_CTRL));
    let (st, c, ctrl) = run(false);
    assert_eq!((st, ctrl), (TsxState::Enable, Some(0)));
    assert!(c.has(RTM) && c.has(HLE));
    // No TSX_CTRL enumeration: nothing written.
    let mut c = cpu(b"GenuineIntel", 6, 0x55, &[RTM]);
    assert_eq!(tsx::boot(&mut c, &mut Rec::default(), TsxMode::Auto), TsxState::NotSupported);
    assert!(c.has(RTM));
    // Always-abort parts hide TSX through TSX_FORCE_ABORT.
    let mut c = cpu(b"GenuineIntel", 6, 0x8c, &[RTM, RTM_ALWAYS_ABORT, TSX_FORCE_ABORT]);
    let mut p = Rec::with(&[(m::TSX_FORCE_ABORT, 0)]);
    assert_eq!(tsx::boot(&mut c, &mut p, TsxMode::Auto), TsxState::RtmAlwaysAbort);
    assert_eq!(p.msr(m::TSX_FORCE_ABORT), Some(m::TFA_TSX_CPUID_CLEAR));
    assert!(!c.has(RTM));
    // A secondary applies the boot decision to its own MSR.
    let mut c = cpu(b"GenuineIntel", 6, 0x55, &[]);
    let mut p = Rec::with(&[(m::IA32_TSX_CTRL, m::TSX_CTRL_CPUID_CLEAR)]);
    tsx::ap(&mut c, &mut p, TsxState::Enable);
    assert_eq!(p.msr(m::IA32_TSX_CTRL), Some(0));
    assert!(c.has(RTM) && c.has(MSR_TSX_CTRL));
}

#[test]
fn identify_runs_the_intel_hooks() {
    let mut c = cpu(b"GenuineIntel", 6, 0x2a, &[]);
    let mut p = Rec::with(&[(m::MISC_FEATURES_ENABLES, 1), (m::IA32_MISC_ENABLE, m::MISC_ENABLE_FAST_STRING)]);
    identify(&mut c, &mut p, false, false);
    assert!(c.has(CONSTANT_TSC) && c.has(REP_GOOD));
    assert_eq!(p.shadow, Some(0));
}
