// Centaur (VIA) identification hooks (`20§2.4`): constant-rate TSC by
// family/model, PadLock unit enables, capability word 5. Pure over `Probe`.

use super::decode::CpuCaps;
use super::feature::*;
use super::probe::Probe;
use crate::msr as m;

/// Centaur extended leaves: C000_0000h EAX = highest, C000_0001h EDX =
/// PadLock present/enabled bits.
pub const CPUID_CENTAUR_MAX: u32 = 0xc000_0000;
pub const CPUID_CENTAUR_FEATURES: u32 = 0xc000_0001;
/// C000_0001h EDX: RNG present/enabled, ACE present/enabled.
pub const RNG_PRESENT: u32 = 1 << 2;
pub const RNG_ENABLED: u32 = 1 << 3;
pub const ACE_PRESENT: u32 = 1 << 6;
pub const ACE_ENABLED: u32 = 1 << 7;
const FAM6: u32 = 6;
const FAM7: u32 = 7;
/// First family-6 model (Nano) with a constant-rate TSC and good REP strings.
const FAM6_CONSTANT_TSC_MODEL: u32 = 0x0f;

/// Whether `(units & (present|enabled)) == present`: present but disabled. # C: O(1)
pub const fn needs_enable(units: u32, present: u32, enabled: u32) -> bool { units & (present | enabled) == present }

/// PadLock word for leaf C000_0001h, or `None` when the leaf is absent. # C: O(1)
pub fn padlock_edx(p: &mut dyn Probe) -> Option<u32> {
    if p.cpuid(CPUID_CENTAUR_MAX, 0).0 < CPUID_CENTAUR_FEATURES { return None; }
    Some(p.cpuid(CPUID_CENTAUR_FEATURES, 0).3)
}

/// Early per-CPU step: family 6 model ≥ 0Fh and family ≥ 7 have a
/// constant-rate TSC; the invariant-TSC bit adds non-stop. # C: O(1)
pub fn early(c: &mut CpuCaps, _: &mut dyn Probe) {
    if (c.id.family == FAM6 && c.id.model >= FAM6_CONSTANT_TSC_MODEL) || c.id.family >= FAM7 { c.set(CONSTANT_TSC); }
    super::vendor::early_init_tsc(c);
}

/// Enable a present-but-disabled ACE and RNG, then record word 5. # C: O(1)
fn init_c3(c: &mut CpuCaps, p: &mut dyn Probe) {
    if let Some(units) = padlock_edx(p) {
        if needs_enable(units, ACE_PRESENT, ACE_ENABLED) {
            if let Some(v) = p.rdmsr(m::VIA_FCR) { p.wrmsr(m::VIA_FCR, v | m::VIA_FCR_ACE); }
            klog::write_raw(b"[cpu] Enabled ACE h/w crypto\n");
        }
        if needs_enable(units, RNG_PRESENT, RNG_ENABLED) {
            if let Some(v) = p.rdmsr(m::VIA_RNG) { p.wrmsr(m::VIA_RNG, v | m::VIA_RNG_ENABLE); }
            klog::write_raw(b"[cpu] Enabled h/w RNG\n");
        }
        c.words[W_C001_EDX] = p.cpuid(CPUID_CENTAUR_FEATURES, 0).3;
    }
    if (c.id.family == FAM6 && c.id.model >= FAM6_CONSTANT_TSC_MODEL) || c.id.family >= FAM7 { c.set(REP_GOOD); }
}

/// Per-CPU init: architectural perfmon, PadLock units, serializing LFENCE.
/// # C: O(1)
pub fn init(c: &mut CpuCaps, p: &mut dyn Probe, _rdrand_force: bool) {
    early(c, p);
    super::vendor::init_arch_perfmon(c, p);
    if c.id.family >= FAM6 { init_c3(c, p); }
    c.set(LFENCE_RDTSC);
}
