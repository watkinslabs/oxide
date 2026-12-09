// Hygon identification hooks (`20§2.4`). Pure over `Probe`.

use super::decode::CpuCaps;
use super::feature::APIC_MSRS_FENCE;
use super::probe::Probe;
use crate::msr as m;

/// Early per-CPU step: patch level, invariant TSC. # C: O(1)
pub fn early(c: &mut CpuCaps, p: &mut dyn Probe) {
    c.id.microcode = p.rdmsr(m::UCODE_REV).unwrap_or(0) as u32;
    super::vendor::early_init_tsc(c);
}

/// Per-CPU init: x2APIC and TSC-deadline MSR writes need no fence. # C: O(1)
pub fn init(c: &mut CpuCaps, _p: &mut dyn Probe, _rdrand_force: bool) { c.unset(APIC_MSRS_FENCE); }
