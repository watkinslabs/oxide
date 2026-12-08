// Intel identification: microcode revision, microcode-gated feature
// withdrawals, TSC rate model rules, fast strings, per-CPU errata and
// `MISC_FEATURES_ENABLES` (`20§2.4`). Pure over `Probe`.

use super::bugs::*;
use super::decode::CpuCaps;
use super::feature::*;
use super::ids::*;
use super::matching::{first, intel, Row};
use super::probe::Probe;
use super::sanitize::clear;
use crate::msr as m;

const CPUID_LEAF1: u32 = 1;
/// Earliest model with `IA32_MISC_ENABLE` fast-string control (Dothan).
const INTEL_PENTIUM_M_DOTHAN: u32 = 0x0d;
/// Family 6 models from Pentium Pro through Yonah: PAT erratum AN7.
const INTEL_PENTIUM_PRO: u32 = 0x01;
/// NetBurst family and its constant-rate-TSC models (Prescott..Cedarmill).
const INTEL_FAM15: u32 = 0x0f;
const INTEL_P4_PRESCOTT: u32 = 0x03;
const INTEL_P4_CEDARMILL: u32 = 0x06;
/// Quark X1000 (family 5): PGE must not be used for TLB flushes.
const INTEL_FAM5: u32 = 5;
const INTEL_QUARK_X1000: u32 = 0x09;
/// Bonnell steppings and microcode with the large-page invalidation erratum.
const BONNELL_PSE_LAST_STEPPING: u32 = 2;
const BONNELL_PSE_MICROCODE: u32 = 0x20e;
const INTEL_CORE2_DUNNINGTON: u32 = 0x1d;
const INTEL_NEHALEM_EX: u32 = 0x2e;
const INTEL_WESTMERE_EX: u32 = 0x2f;
const S: u32 = 0xf;

/// `(model, stepping, last bad revision)`: microcode whose speculation
/// controls are broken; the controls are withdrawn on these.
static SPECTRE_BAD_MICROCODE: &[(u32, u32, u32)] = &[
    (INTEL_KABYLAKE, 0x0b, 0x80), (INTEL_KABYLAKE, 0x0a, 0x80), (INTEL_KABYLAKE, 0x09, 0x80),
    (INTEL_KABYLAKE_L, 0x0a, 0x80), (INTEL_KABYLAKE_L, 0x09, 0x80),
    (INTEL_SKYLAKE_X, 0x03, 0x0100013e), (INTEL_SKYLAKE_X, 0x04, 0x0200003c),
    (INTEL_BROADWELL, 0x04, 0x28), (INTEL_BROADWELL_G, 0x01, 0x1b), (INTEL_BROADWELL_D, 0x02, 0x14),
    (INTEL_BROADWELL_D, 0x03, 0x07000011), (INTEL_BROADWELL_X, 0x01, 0x0b000025),
    (INTEL_HASWELL_L, 0x01, 0x21), (INTEL_HASWELL_G, 0x01, 0x18), (INTEL_HASWELL, 0x03, 0x23),
    (INTEL_HASWELL_X, 0x02, 0x3b), (INTEL_HASWELL_X, 0x04, 0x10), (INTEL_IVYBRIDGE_X, 0x04, 0x42a),
    (INTEL_SANDYBRIDGE_X, 0x06, 0x61b), (INTEL_SANDYBRIDGE_X, 0x07, 0x712),
];

/// Minimum microcode for a working TSC-deadline timer, per model/stepping.
pub static DEADLINE_MICROCODE: &[Row<u32>] = &[
    intel(INTEL_HASWELL_X, 0x2, 0x2, 0x3a), intel(INTEL_HASWELL_X, 0x4, 0x4, 0x0f),
    intel(INTEL_BROADWELL_X, 0, S, 0x0b000020),
    intel(INTEL_BROADWELL_D, 0x2, 0x2, 0x00000011), intel(INTEL_BROADWELL_D, 0x3, 0x3, 0x0700000e),
    intel(INTEL_BROADWELL_D, 0x4, 0x4, 0x0f00000c), intel(INTEL_BROADWELL_D, 0x5, 0x5, 0x0e000003),
    intel(INTEL_SKYLAKE_X, 0x3, 0x3, 0x01000136), intel(INTEL_SKYLAKE_X, 0x4, 0x4, 0x02000014),
    intel(INTEL_SKYLAKE_X, 0x5, 0xf, 0),
    intel(INTEL_HASWELL, 0, S, 0x22), intel(INTEL_HASWELL_L, 0, S, 0x20), intel(INTEL_HASWELL_G, 0, S, 0x17),
    intel(INTEL_BROADWELL, 0, S, 0x25), intel(INTEL_BROADWELL_G, 0, S, 0x17),
    intel(INTEL_SKYLAKE_L, 0, S, 0xb2), intel(INTEL_SKYLAKE, 0, S, 0xb2),
    intel(INTEL_KABYLAKE_L, 0, S, 0x52), intel(INTEL_KABYLAKE, 0, S, 0x52),
];

/// Microcode revision: zero the signature MSR, execute CPUID.1, read the
/// revision from the high half. # C: O(1)
pub fn microcode_revision(p: &mut dyn Probe) -> u32 {
    if !p.wrmsr(m::UCODE_REV, 0) { return 0; }
    let _ = p.cpuid(CPUID_LEAF1, 0);
    p.rdmsr(m::UCODE_REV).map(|v| (v >> 32) as u32).unwrap_or(0)
}

fn bad_spectre_microcode(c: &CpuCaps) -> bool {
    if c.has(HYPERVISOR) || c.id.family != INTEL_FAM6 { return false; }
    SPECTRE_BAD_MICROCODE.iter().find(|(mo, st, _)| *mo == c.id.model && *st == c.id.stepping)
        .is_some_and(|(_, _, rev)| c.id.microcode <= *rev)
}

/// Invariant-TSC bit, else the model rule: NetBurst Prescott..Cedarmill and
/// Core Yonah..Ivy Bridge run the TSC at a constant rate without enumerating
/// it. Parts whose TSC survives S3 get `NONSTOP_TSC_S3`. # C: O(1)
pub fn early_tsc(c: &mut CpuCaps) {
    let (fam, model) = (c.id.family, c.id.model);
    if c.id.x86_power & super::vendor::POWER_INVARIANT_TSC != 0 { super::vendor::early_init_tsc(c); }
    else if (fam == INTEL_FAM15 && (INTEL_P4_PRESCOTT..=INTEL_P4_CEDARMILL).contains(&model))
        || (fam == INTEL_FAM6 && (INTEL_CORE_YONAH..=INTEL_IVYBRIDGE).contains(&model)) { c.set(CONSTANT_TSC); }
    if fam == INTEL_FAM6 && matches!(model, INTEL_ATOM_SALTWELL_MID | INTEL_ATOM_SALTWELL_TABLET
        | INTEL_ATOM_SILVERMONT_MID | INTEL_ATOM_AIRMONT_NP) { c.set(NONSTOP_TSC_S3); }
}

/// Fast strings: firmware's `MISC_ENABLE.FAST_STRING` choice decides
/// `REP_GOOD`, and a disabled setting withdraws ERMS too. # C: O(1)
fn early_fast_string(c: &mut CpuCaps, p: &mut dyn Probe) {
    let dothan_or_later = c.id.family > INTEL_FAM6 || (c.id.family == INTEL_FAM6 && c.id.model >= INTEL_PENTIUM_M_DOTHAN);
    if !dothan_or_later { return; }
    match p.rdmsr(m::IA32_MISC_ENABLE) {
        Some(v) if v & m::MISC_ENABLE_FAST_STRING != 0 => c.set(REP_GOOD),
        Some(_) => {
            klog::write_raw(b"[cpu] Disabled fast string operations\n");
            clear(c, REP_GOOD); clear(c, ERMS);
        }
        None => {}
    }
}

/// Early per-CPU step: microcode revision, broken speculation-control
/// microcode, Bonnell large-page erratum, TSC rate rules, PAT erratum,
/// firmware fast-string choice, Quark PGE. # C: O(table)
pub fn early(c: &mut CpuCaps, p: &mut dyn Probe) {
    if c.id.family >= INTEL_FAM6 { c.id.microcode = microcode_revision(p); }
    let spec = [SPEC_CTRL, INTEL_STIBP, IBRS, IBPB, STIBP];
    if spec.iter().any(|f| c.has(*f)) && bad_spectre_microcode(c) {
        klog::write_raw(b"[cpu] Intel Spectre v2 broken microcode detected; disabling Speculation Control\n");
        for f in [IBRS, IBPB, STIBP, SPEC_CTRL, MSR_SPEC_CTRL, INTEL_STIBP, SSBD, SPEC_CTRL_SSBD] { c.unset(f); }
    }
    let f6 = c.id.family == INTEL_FAM6;
    if f6 && c.id.model == INTEL_ATOM_BONNELL && c.id.stepping <= BONNELL_PSE_LAST_STEPPING
        && c.id.microcode < BONNELL_PSE_MICROCODE {
        klog::write_raw(b"[cpu] Atom PSE erratum detected, BIOS microcode update recommended\n");
        clear(c, PSE);
    }
    early_tsc(c);
    if f6 && (INTEL_PENTIUM_PRO..=INTEL_CORE_YONAH).contains(&c.id.model) { clear(c, PAT); }
    early_fast_string(c, p);
    if c.id.family == INTEL_FAM5 && c.id.model == INTEL_QUARK_X1000 {
        klog::write_raw(b"[cpu] Disabling PGE capability bit\n");
        clear(c, PGE);
    }
}

/// CPUID faulting: enumerated by `PLATFORM_INFO`. # C: O(1)
fn init_cpuid_fault(c: &mut CpuCaps, p: &mut dyn Probe) {
    if p.rdmsr(m::MSR_PLATFORM_INFO).is_some_and(|v| v & m::PLATFORM_INFO_CPUID_FAULT != 0) { c.set(CPUID_FAULT); }
}

/// Ring-3 MONITOR/MWAIT on Xeon Phi: model-identified only. Returns the
/// enable bit for the shadow. # C: O(1)
fn probe_ring3mwait(c: &mut CpuCaps) -> u64 {
    if c.id.family != INTEL_FAM6 || !matches!(c.id.model, INTEL_XEON_PHI_KNL | INTEL_XEON_PHI_KNM) { return 0; }
    c.set(RING3MWAIT);
    m::MISC_FEATURES_ENABLES_RING3MWAIT
}

/// `MISC_FEATURES_ENABLES` exists: reset this CPU's shadow to the enables
/// init chooses (CPUID faulting off), record the capabilities, write the
/// MSR from the shadow. Absent MSR: no capability. # C: O(1)
pub fn init_misc_features(c: &mut CpuCaps, p: &mut dyn Probe) {
    if p.rdmsr(m::MISC_FEATURES_ENABLES).is_none() { return; }
    init_cpuid_fault(c, p);
    let shadow = probe_ring3mwait(c);
    p.set_misc_shadow(shadow);
    p.wrmsr(m::MISC_FEATURES_ENABLES, shadow);
}

/// Per-CPU init: architectural perfmon, serializing LFENCE, BTS/PEBS,
/// CLFLUSH-before-MONITOR and MONITOR-needs-IPI errata, misc features.
/// # C: O(1)
pub fn init(c: &mut CpuCaps, p: &mut dyn Probe, _rdrand_force: bool) {
    super::vendor::init_arch_perfmon(c, p);
    if c.has(XMM2) { c.set(LFENCE_RDTSC); }
    if c.has(DS) {
        if let Some(v) = p.rdmsr(m::IA32_MISC_ENABLE) {
            if v & m::MISC_ENABLE_BTS_UNAVAIL == 0 { c.set(BTS); }
            if v & m::MISC_ENABLE_PEBS_UNAVAIL == 0 { c.set(PEBS); }
        }
    }
    let f6 = c.id.family == INTEL_FAM6;
    if c.has(CLFLUSH) && f6 && matches!(c.id.model, INTEL_CORE2_DUNNINGTON | INTEL_NEHALEM_EX | INTEL_WESTMERE_EX) {
        c.set(BUG_CLFLUSH_MONITOR);
    }
    if c.has(MWAIT) && f6 && matches!(c.id.model, INTEL_ATOM_GOLDMONT | INTEL_LUNARLAKE_M) { c.set(BUG_MONITOR); }
    init_misc_features(c, p);
}

/// TSC-deadline timer validity: present, and either virtualized or on
/// microcode at least the model's minimum. `false` withdraws the feature.
/// # C: O(table)
pub fn deadline_timer_valid(c: &CpuCaps) -> bool {
    if !c.has(TSC_DEADLINE_TIMER) { return false; }
    if c.has(HYPERVISOR) { return true; }
    match first(DEADLINE_MICROCODE, &c.id) { None => true, Some(rev) => c.id.microcode >= rev }
}
