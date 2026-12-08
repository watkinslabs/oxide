// Bug-bit derivation and vendor errata over synthetic identifications and
// a recording MSR fake (`20§2.4`).

use super::super::bugs::*;
use super::super::decode::CpuCaps;
use super::super::feature::*;
use super::super::identify::identify;
use super::super::probe::Probe;
use super::super::{amd, intel, sanitize};
use super::models;
use crate::msr as m;
extern crate alloc;
use alloc::vec::Vec;

/// MSR file with optional rejected registers; CPUID leaf 1 ECX reflects
/// the AMD RDRAND override when `cpuid_follows_override`.
struct Fake { msrs: [(u32, u64); 24], n: usize, reject: &'static [u32], ecx1: u32, cpuid_follows_override: bool, null_clears: bool }

impl Fake {
    fn new(init: &[(u32, u64)]) -> Self {
        let mut f = Fake { msrs: [(0, 0); 24], n: 0, reject: &[], ecx1: 0, cpuid_follows_override: true, null_clears: false };
        for &(r, v) in init { f.put(r, v); }
        f
    }
    fn get(&self, r: u32) -> Option<u64> { self.msrs[..self.n].iter().find(|(k, _)| *k == r).map(|(_, v)| *v) }
    fn put(&mut self, r: u32, v: u64) {
        match self.msrs[..self.n].iter_mut().find(|(k, _)| *k == r) { Some(e) => e.1 = v, None => { self.msrs[self.n] = (r, v); self.n += 1; } }
    }
    fn bit(&self, r: u32, b: u32) -> bool { self.get(r).is_some_and(|v| v & 1 << b != 0) }
}

impl Probe for Fake {
    fn rdmsr(&mut self, r: u32) -> Option<u64> { if self.reject.contains(&r) { None } else { Some(self.get(r).unwrap_or(0)) } }
    fn wrmsr(&mut self, r: u32, v: u64) -> bool { if self.reject.contains(&r) { return false; } self.put(r, v); true }
    fn cpuid(&mut self, l: u32, _s: u32) -> (u32, u32, u32, u32) {
        if l != 1 { return (0, 0, 0, 0); }
        let hidden = self.cpuid_follows_override && self.get(m::AMD64_CPUID_FN_1).is_some_and(|v| v & 1 << m::CPUID_FN_1_RDRAND_BIT == 0);
        (0, 0, if hidden { self.ecx1 & !(1 << 30) } else { self.ecx1 }, 0)
    }
    fn null_seg_clears_base(&mut self) -> bool { self.null_clears }
    fn set_misc_shadow(&mut self, _: u64) {}
}

fn cpu(vendor: Vendor, family: u32, model: u32, stepping: u32, feats: &[Feature]) -> CpuCaps {
    let mut c = CpuCaps::default();
    c.id.vendor = vendor; c.id.family = family; c.id.model = model; c.id.stepping = stepping;
    for f in feats { c.set(*f); }
    c
}

fn bug_names(c: &CpuCaps) -> Vec<&'static str> {
    BUG_FLAGS.iter().filter(|(b, n)| c.has(*b) && !n.is_empty()).map(|(_, n)| *n).collect()
}

#[test]
fn bug_numbers_follow_the_capability_words() {
    assert_eq!(BUG_F00F.0 as usize, NCAPINTS * 32);
    assert_eq!(BUG_SRSO.0 as usize, NCAPINTS * 32 + 32);
    assert_eq!(BUG_VMSCAPE.0 as usize, NCAPINTS * 32 + 42);
    assert!(BUG_FLAGS.windows(2).all(|w| w[0].0 .0 < w[1].0 .0));
    assert_eq!(IBRS_ENHANCED.0, 7 * 32 + 30);
    assert_eq!(ZEN1.0, 11 * 32 + 31);
    assert_eq!(AUTOIBRS.0, 20 * 32 + 8);
}

#[test]
fn haswell_guest_bug_set() {
    let mut c = models::HASWELL.decode();
    sanitize::sanitize(&mut c);
    identify(&mut c, &mut Fake::new(&[]), true, false);
    assert_eq!(bug_names(&c), ["cpu_meltdown", "spectre_v1", "spectre_v2", "spec_store_bypass", "l1tf", "mds",
        "swapgs", "itlb_multihit", "srbds", "bhi", "spectre_v2_user", "its"]);
}

#[test]
fn arch_capabilities_immunity_bits_remove_bugs() {
    let mut c = cpu(Vendor::Intel, 6, super::super::ids::INTEL_SAPPHIRERAPIDS_X, 8, &[ARCH_CAPABILITIES, RTM, AVX, RDRAND, XMM2]);
    let cap = arch_cap::RDCL_NO | arch_cap::IBRS_ALL | arch_cap::SSB_NO | arch_cap::MDS_NO | arch_cap::PSCHANGE_MC_NO
        | arch_cap::TAA_NO | arch_cap::PBRSB_NO | arch_cap::GDS_NO | arch_cap::RFDS_NO | arch_cap::ITS_NO;
    identify(&mut c, &mut Fake::new(&[(m::IA32_ARCH_CAPABILITIES, cap)]), true, false);
    assert!(c.has(IBRS_ENHANCED));
    assert_eq!(bug_names(&c), ["spectre_v1", "spectre_v2", "swapgs", "bhi", "spectre_v2_user", "vmscape"]);
}

#[test]
fn epyc_genoa_guest_bug_set_and_amd_init() {
    let mut c = models::GENOA.decode();
    sanitize::sanitize(&mut c);
    let mut p = Fake::new(&[]);
    identify(&mut c, &mut p, true, false);
    assert!(c.has(ZEN4) && c.has(ZEN) && c.has(LFENCE_RDTSC) && c.has(ARAT));
    assert!(p.bit(m::AMD64_DE_CFG, m::DE_CFG_LFENCE_SERIALIZE_BIT));
    // Guest: the Zen4 BTB chicken bit is a bare-metal write only.
    assert!(!p.bit(m::ZEN_BP_CFG, m::BP_CFG_ZEN4_SHARED_BTB_FIX_BIT));
    assert_eq!(bug_names(&c), ["fxsave_leak", "sysret_ss_attrs", "null_seg", "spectre_v1", "spectre_v2",
        "spec_store_bypass", "srso", "spectre_v2_user", "tsa"]);
}

#[test]
fn qemu64_is_k8_with_erratum_400() {
    let mut c = models::QEMU64.decode();
    sanitize::sanitize(&mut c);
    let mut p = Fake::new(&[]);
    identify(&mut c, &mut p, true, false);
    assert!(p.bit(m::K7_HWCR, m::K7_HWCR_FFDIS_BIT));
    assert_eq!(bug_names(&c), ["fxsave_leak", "sysret_ss_attrs", "null_seg", "swapgs_fence", "amd_e400",
        "spectre_v1", "spectre_v2", "spectre_v2_user"]);
}

#[test]
fn rejected_errata_msrs_are_tolerated() {
    let mut c = models::QEMU64.decode();
    sanitize::sanitize(&mut c);
    let mut p = Fake::new(&[]);
    p.reject = &[m::K7_HWCR, m::AMD64_DE_CFG];
    identify(&mut c, &mut p, true, false);
    assert!(p.get(m::K7_HWCR).is_none() && p.get(m::AMD64_DE_CFG).is_none());
}

#[test]
fn tsc_deadline_withdrawn_on_old_microcode() {
    let sky = super::super::ids::INTEL_SKYLAKE;
    let run = |rev: u32, hv: bool| {
        let mut c = cpu(Vendor::Intel, 6, sky, 3, &[TSC_DEADLINE_TIMER]);
        if hv { c.set(HYPERVISOR); }
        let mut p = Fake::new(&[(m::UCODE_REV, (rev as u64) << 32)]);
        // The revision read zeroes the MSR first; the fake keeps the
        // pre-loaded revision by restoring it on CPUID.1 below.
        p.reject = &[];
        let w = super::super::identify::identify(&mut c, &mut RevProbe(p, rev), true, false);
        (c.has(TSC_DEADLINE_TIMER), w.deadline_min_microcode)
    };
    assert_eq!(run(0xb1, false), (false, Some(0xb2)));
    assert_eq!(run(0xb2, false), (true, None));
    assert_eq!(run(0x10, true), (true, None));
}

/// Intel signature MSR: CPUID.1 after the zero write latches the revision.
struct RevProbe(Fake, u32);
impl Probe for RevProbe {
    fn rdmsr(&mut self, r: u32) -> Option<u64> { self.0.rdmsr(r) }
    fn wrmsr(&mut self, r: u32, v: u64) -> bool { self.0.wrmsr(r, v) }
    fn cpuid(&mut self, l: u32, s: u32) -> (u32, u32, u32, u32) {
        if l == 1 { self.0.put(m::UCODE_REV, (self.1 as u64) << 32); }
        self.0.cpuid(l, s)
    }
    fn null_seg_clears_base(&mut self) -> bool { false }
    fn set_misc_shadow(&mut self, _: u64) {}
}

#[test]
fn zenbleed_chicken_bit_follows_microcode() {
    let run = |rev: u32| {
        let mut c = cpu(Vendor::Amd, 0x17, 0x31, 0, &[AVX, XMM2]);
        c.id.microcode = rev;
        let mut p = Fake::new(&[]);
        let need = amd::zenbleed_check(&c, &mut p);
        (need, p.bit(m::AMD64_DE_CFG, m::DE_CFG_ZEN2_FP_BACKUP_FIX_BIT))
    };
    assert_eq!(run(0x0830107a), (true, true));
    assert_eq!(run(0x0830107b), (false, false));
    let mut g = cpu(Vendor::Amd, 0x17, 0x31, 0, &[AVX, HYPERVISOR]);
    g.id.microcode = 0;
    assert!(!amd::zenbleed_check(&g, &mut Fake::new(&[])));
}

#[test]
fn zen2_init_applies_erratum_1386_and_zenbleed() {
    let mut c = cpu(Vendor::Amd, 0x17, 0x31, 0, &[AVX, XMM2, XSAVE, FXSR, FPU, XSAVES, XSAVEC]);
    let mut p = Fake::new(&[(m::UCODE_REV, 0x0830_1050)]);
    identify(&mut c, &mut p, true, false);
    assert!(c.has(ZEN2) && !c.has(XSAVES) && c.has(XSAVEC));
    assert!(p.bit(m::AMD64_DE_CFG, m::DE_CFG_ZEN2_FP_BACKUP_FIX_BIT));
    assert!(p.bit(m::ZEN_BP_CFG, m::BP_CFG_ZEN2_BUG_FIX_BIT));
    assert!(c.has(BUG_RETBLEED) && c.has(BUG_SMT_RSB) && c.has(BUG_SRSO));
}

#[test]
fn rdrand_hidden_on_family_16h_unless_hypervisor_ignores() {
    let mk = || cpu(Vendor::Amd, 0x16, 0x30, 1, &[RDRAND]);
    let mut c = mk();
    let mut p = Fake::new(&[(m::AMD64_CPUID_FN_1, 1 << m::CPUID_FN_1_RDRAND_BIT)]);
    p.ecx1 = 1 << 30;
    assert!(amd::clear_rdrand_cpuid_bit(&mut c, &mut p, false));
    assert!(!c.has(RDRAND) && !p.bit(m::AMD64_CPUID_FN_1, m::CPUID_FN_1_RDRAND_BIT));
    let mut c = mk();
    let mut p = Fake::new(&[(m::AMD64_CPUID_FN_1, 1 << m::CPUID_FN_1_RDRAND_BIT)]);
    p.ecx1 = 1 << 30; p.cpuid_follows_override = false;
    assert!(!amd::clear_rdrand_cpuid_bit(&mut c, &mut p, false));
    assert!(c.has(RDRAND));
    let mut c = mk();
    let mut p = Fake::new(&[]);
    p.ecx1 = 1 << 30;
    assert!(!amd::clear_rdrand_cpuid_bit(&mut c, &mut p, true), "rdrand=force keeps it");
    assert!(super::super::saves_cpuid_fn1(&mk().id));
    assert!(!super::super::saves_cpuid_fn1(&cpu(Vendor::Amd, 0x17, 0, 0, &[]).id));
}

#[test]
fn bad_spectre_microcode_withdraws_speculation_controls() {
    let mut c = cpu(Vendor::Intel, 6, super::super::ids::INTEL_HASWELL, 3, &[SPEC_CTRL, IBRS, IBPB, STIBP, INTEL_STIBP]);
    intel::early(&mut c, &mut RevProbe(Fake::new(&[]), 0x23));
    assert!(!c.has(IBRS) && !c.has(SPEC_CTRL) && !c.has(STIBP));
    let mut c = cpu(Vendor::Intel, 6, super::super::ids::INTEL_HASWELL, 3, &[SPEC_CTRL, IBRS]);
    intel::early(&mut c, &mut RevProbe(Fake::new(&[]), 0x24));
    assert!(c.has(IBRS) && c.has(SPEC_CTRL));
}

#[test]
fn null_selector_probe_on_zen_bare_metal() {
    let mut c = cpu(Vendor::Amd, 0x17, 0x31, 0, &[]);
    let mut p = Fake::new(&[]); p.null_clears = true;
    amd::null_seg(&mut c, &mut p);
    assert!(!c.has(BUG_NULL_SEG));
    p.null_clears = false;
    amd::null_seg(&mut c, &mut p);
    assert!(c.has(BUG_NULL_SEG));
    let mut c = cpu(Vendor::Amd, 0x19, 0x11, 0, &[NULL_SEL_CLR_BASE]);
    amd::null_seg(&mut c, &mut p);
    assert!(!c.has(BUG_NULL_SEG));
}

#[test]
fn secondary_keeps_boot_cpu_bugs_and_forced_eibrs() {
    let mut ap = cpu(Vendor::Intel, 6, 0x8f, 8, &[]);
    let w = sanitize::secondary_words(&ap);
    assert!(w[NCAPINTS..].iter().all(|b| *b == u32::MAX));
    assert!(w[IBRS_ENHANCED.word()] & IBRS_ENHANCED.mask() != 0);
    ap.set(BUG_MDS);
}
