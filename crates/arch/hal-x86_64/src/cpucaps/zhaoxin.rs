// Zhaoxin identification hooks (`20§2.4`): constant-rate TSC from family 6,
// PadLock unit enables through FCR57, capability word 5. Pure over `Probe`.

use super::centaur::{needs_enable, padlock_edx, ACE_ENABLED, ACE_PRESENT, CPUID_CENTAUR_FEATURES, RNG_ENABLED, RNG_PRESENT};
use super::decode::CpuCaps;
use super::feature::*;
use super::probe::Probe;
use crate::msr as m;

const FAM6: u32 = 6;

/// Early per-CPU step: family ≥ 6 has a constant-rate TSC; the
/// invariant-TSC bit adds non-stop. # C: O(1)
pub fn early(c: &mut CpuCaps, _: &mut dyn Probe) {
    if c.id.family >= FAM6 { c.set(CONSTANT_TSC); }
    super::vendor::early_init_tsc(c);
}

/// Enable a present-but-disabled ACE and RNG, record word 5, REP_GOOD.
/// # C: O(1)
fn init_cap(c: &mut CpuCaps, p: &mut dyn Probe) {
    if let Some(units) = padlock_edx(p) {
        if needs_enable(units, ACE_PRESENT, ACE_ENABLED) {
            if let Some(v) = p.rdmsr(m::ZHAOXIN_FCR57) { p.wrmsr(m::ZHAOXIN_FCR57, v | m::ZHAOXIN_FCR57_ACE); }
            klog::write_raw(b"[cpu] Enabled ACE h/w crypto\n");
        }
        if needs_enable(units, RNG_PRESENT, RNG_ENABLED) {
            if let Some(v) = p.rdmsr(m::ZHAOXIN_FCR57) { p.wrmsr(m::ZHAOXIN_FCR57, v | m::ZHAOXIN_FCR57_RNG); }
            klog::write_raw(b"[cpu] Enabled h/w RNG\n");
        }
        c.words[W_C001_EDX] = p.cpuid(CPUID_CENTAUR_FEATURES, 0).3;
    }
    c.set(REP_GOOD);
}

/// Per-CPU init: architectural perfmon, PadLock units, serializing LFENCE.
/// # C: O(1)
pub fn init(c: &mut CpuCaps, p: &mut dyn Probe, _rdrand_force: bool) {
    early(c, p);
    super::vendor::init_arch_perfmon(c, p);
    if c.id.family >= FAM6 { init_cap(c, p); }
    c.set(LFENCE_RDTSC);
}
