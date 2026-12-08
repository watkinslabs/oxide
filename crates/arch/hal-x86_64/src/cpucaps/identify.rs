// Identification pipeline after CPUID decode + sanitize (`20§2.4`), in the
// order the vendor ABI fixes: speculation enumeration MSR, vendor early
// step (microcode), boot-CPU vendor step, bug derivation (boot CPU only),
// vendor init errata, then the boot-CPU TSC-deadline microcode check.
// Pure over `Probe`; `live` runs it on every CPU.

use super::decode::{CpuCaps, CpuIdent};
use super::feature::*;
use super::ids::{AMD_FAM_15H, AMD_FAM_16H};
use super::probe::Probe;
use super::{amd, bugs, intel, sanitize};
use crate::msr as m;

/// What identification withdrew that the boot log should name.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Withdrawn {
    /// TSC-deadline cleared: microcode below this revision.
    pub deadline_min_microcode: Option<u32>,
}

/// Run the post-decode steps on one CPU. `boot` = boot CPU (bug derivation
/// and the deadline check run there only). `rdrand_force` keeps RDRAND on
/// families that would hide it. # C: O(table rows)
pub fn identify(c: &mut CpuCaps, p: &mut impl Probe, boot: bool, rdrand_force: bool) -> Withdrawn {
    let mut w = Withdrawn::default();
    if c.has(ARCH_CAPABILITIES) { c.id.arch_cap = p.rdmsr(m::IA32_ARCH_CAPABILITIES).unwrap_or(0); }
    match c.id.vendor {
        Vendor::Intel => intel::early(c, p),
        Vendor::Amd => amd::early(c, p),
        Vendor::Hygon => c.id.microcode = p.rdmsr(m::UCODE_REV).unwrap_or(0) as u32,
        _ => {}
    }
    amd::bsp_init(c);
    if boot { bugs::set_bug_bits(c); }
    match c.id.vendor {
        Vendor::Intel => intel::init(c),
        Vendor::Amd => amd::init(c, p, rdrand_force),
        _ => {}
    }
    if boot && c.has(TSC_DEADLINE_TIMER) && !intel::deadline_timer_valid(c) {
        w.deadline_min_microcode = super::matching::first(intel::DEADLINE_MICROCODE, &c.id);
        sanitize::clear(c, TSC_DEADLINE_TIMER);
    }
    w
}

/// Families whose CPUID override MSR (RDRAND hide) must be carried across
/// a sleep. # C: O(1)
pub fn saves_cpuid_fn1(id: &CpuIdent) -> bool {
    id.vendor == Vendor::Amd && (id.family == AMD_FAM_15H || id.family == AMD_FAM_16H)
}
