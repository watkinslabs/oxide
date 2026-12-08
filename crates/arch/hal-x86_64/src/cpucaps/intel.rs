// Intel identification: microcode revision, microcode-gated feature
// withdrawals and per-CPU errata (`20§2.4`). Pure over `Probe`.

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

/// Early per-CPU step: microcode revision, broken speculation-control
/// microcode, firmware-disabled fast strings. # C: O(table)
pub fn early(c: &mut CpuCaps, p: &mut dyn Probe) {
    if c.id.family >= INTEL_FAM6 { c.id.microcode = microcode_revision(p); }
    super::vendor::early_init_tsc(c);
    let spec = [SPEC_CTRL, INTEL_STIBP, IBRS, IBPB, STIBP];
    if spec.iter().any(|f| c.has(*f)) && bad_spectre_microcode(c) {
        klog::write_raw(b"[cpu] Intel Spectre v2 broken microcode detected; disabling Speculation Control\n");
        for f in [IBRS, IBPB, STIBP, SPEC_CTRL, MSR_SPEC_CTRL, INTEL_STIBP, SSBD, SPEC_CTRL_SSBD] { c.unset(f); }
    }
    let dothan_or_later = c.id.family > INTEL_FAM6 || (c.id.family == INTEL_FAM6 && c.id.model >= INTEL_PENTIUM_M_DOTHAN);
    if dothan_or_later && p.rdmsr(m::IA32_MISC_ENABLE).is_some_and(|v| v & m::MISC_ENABLE_FAST_STRING == 0) {
        clear(c, ERMS);
    }
}

/// CPUID faulting: enumerated by `PLATFORM_INFO` on parts whose
/// `MISC_FEATURES_ENABLES` exists. # C: O(1)
fn init_cpuid_fault(c: &mut CpuCaps, p: &mut dyn Probe) {
    if p.rdmsr(m::MISC_FEATURES_ENABLES).is_none() { return; }
    if p.rdmsr(m::MSR_PLATFORM_INFO).is_some_and(|v| v & m::PLATFORM_INFO_CPUID_FAULT != 0) { c.set(CPUID_FAULT); }
}

/// Per-CPU init: serializing LFENCE, CLFLUSH-before-MONITOR and
/// MONITOR-needs-IPI errata, CPUID faulting. # C: O(1)
pub fn init(c: &mut CpuCaps, p: &mut dyn Probe, _rdrand_force: bool) {
    init_cpuid_fault(c, p);
    if c.has(XMM2) { c.set(LFENCE_RDTSC); }
    let f6 = c.id.family == INTEL_FAM6;
    if c.has(CLFLUSH) && f6 && matches!(c.id.model, INTEL_CORE2_DUNNINGTON | INTEL_NEHALEM_EX | INTEL_WESTMERE_EX) {
        c.set(BUG_CLFLUSH_MONITOR);
    }
    if c.has(MWAIT) && f6 && matches!(c.id.model, INTEL_ATOM_GOLDMONT | INTEL_LUNARLAKE_M) { c.set(BUG_MONITOR); }
}

/// TSC-deadline timer validity: present, and either virtualized or on
/// microcode at least the model's minimum. `false` withdraws the feature.
/// # C: O(table)
pub fn deadline_timer_valid(c: &CpuCaps) -> bool {
    if !c.has(TSC_DEADLINE_TIMER) { return false; }
    if c.has(HYPERVISOR) { return true; }
    match first(DEADLINE_MICROCODE, &c.id) { None => true, Some(rev) => c.id.microcode >= rev }
}
