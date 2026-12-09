// Identification pipeline after CPUID decode + sanitize (`20§2.4`), in the
// order the vendor ABI fixes: speculation enumeration MSR, vendor early
// step (microcode), boot-CPU vendor step, bug derivation (boot CPU only),
// vendor init errata, the boot-CPU TSC-deadline microcode check, then TSX
// control (boot decides, secondaries apply).
// Vendor steps run through the `vendor::CpuDev` decode selected.
// Pure over `Probe`; `live` runs it on every CPU.

use super::decode::CpuCaps;
use super::feature::*;
use super::probe::Probe;
use super::{bugs, intel, sanitize, tsx, vendor};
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
pub fn identify(c: &mut CpuCaps, p: &mut dyn Probe, boot: bool, rdrand_force: bool) -> Withdrawn {
    let mut w = Withdrawn::default();
    let dev = vendor::dev_of(c.id.vendor);
    if c.has(ARCH_CAPABILITIES) { c.id.arch_cap = p.rdmsr(m::IA32_ARCH_CAPABILITIES).unwrap_or(0); }
    (dev.early_init)(c, p);
    (dev.bsp_init)(c);
    if boot { bugs::set_bug_bits(c); }
    // Default: x2APIC/TSC-deadline MSR writes need a store fence; vendor init clears it.
    c.set(APIC_MSRS_FENCE);
    (dev.init)(c, p, rdrand_force);
    if boot && c.has(TSC_DEADLINE_TIMER) && !intel::deadline_timer_valid(c) {
        w.deadline_min_microcode = super::matching::first(intel::DEADLINE_MICROCODE, &c.id);
        sanitize::clear(c, TSC_DEADLINE_TIMER);
    }
    if boot { tsx::boot(c, p, tsx::DEFAULT_MODE); } else { tsx::ap(c, p, tsx::state()); }
    w
}
