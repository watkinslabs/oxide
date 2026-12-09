// Vendor ops table (`20§2.4`): one `CpuDev` per supported vendor, chosen
// once from the leaf-0 identification string. The identification pipeline
// calls the selected device's hooks and never tests the vendor itself.

use super::decode::CpuCaps;
use super::feature::*;
use super::probe::Probe;
use super::{amd, centaur, hygon, intel, zhaoxin};

/// CPUID.8000_0007h EDX bit 8: TSC runs at a constant rate in every P/C-state.
pub const POWER_INVARIANT_TSC: u32 = 1 << 8;

/// One vendor's identification hooks.
pub struct CpuDev {
    pub vendor: Vendor,
    /// Leaf-0 strings (`EBX‖EDX‖ECX`) that select this device.
    pub ident: &'static [&'static [u8; 12]],
    /// Every CPU, before bug derivation: microcode level, early withdrawals.
    pub early_init: fn(&mut CpuCaps, &mut dyn Probe),
    /// Before bug derivation; synthetic bits every CPU must carry.
    pub bsp_init: fn(&mut CpuCaps),
    /// Every CPU, after bug derivation: errata, synthetic bits, MSR fixes.
    /// The flag keeps RDRAND on parts that would hide it.
    pub init: fn(&mut CpuCaps, &mut dyn Probe, bool),
}

fn nop_early(_: &mut CpuCaps, _: &mut dyn Probe) {}
fn nop_bsp(_: &mut CpuCaps) {}
fn nop_init(_: &mut CpuCaps, _: &mut dyn Probe, _: bool) {}

/// Invariant-TSC power bit → constant and non-stop TSC; every supported
/// vendor's early step runs it. # C: O(1)
pub fn early_init_tsc(c: &mut CpuCaps) {
    if c.id.x86_power & POWER_INVARIANT_TSC != 0 { c.set(CONSTANT_TSC); c.set(NONSTOP_TSC); }
}

/// Architectural performance-monitoring leaf: EAX[7:0] version, EAX[15:8]
/// general counters.
const CPUID_LEAF_PERFMON: u32 = 0x0a;

/// `ARCH_PERFMON` when leaf 0Ah reports a version and more than one general
/// counter (Intel, Centaur, Zhaoxin init). # C: O(1)
pub fn init_arch_perfmon(c: &mut CpuCaps, p: &mut dyn Probe) {
    if c.id.max_basic < CPUID_LEAF_PERFMON { return; }
    let eax = p.cpuid(CPUID_LEAF_PERFMON, 0).0;
    if eax & 0xff != 0 && (eax >> 8) & 0xff > 1 { c.set(ARCH_PERFMON); }
}

/// Supported vendors.
pub static CPU_DEVS: &[CpuDev] = &[
    CpuDev { vendor: Vendor::Intel, ident: &[b"GenuineIntel"], early_init: intel::early, bsp_init: nop_bsp, init: intel::init },
    CpuDev { vendor: Vendor::Amd, ident: &[b"AuthenticAMD", b"AMDisbetter!"], early_init: amd::early, bsp_init: amd::bsp_init, init: amd::init },
    CpuDev { vendor: Vendor::Hygon, ident: &[b"HygonGenuine"], early_init: hygon::early, bsp_init: nop_bsp, init: hygon::init },
    CpuDev { vendor: Vendor::Zhaoxin, ident: &[b"  Shanghai  "], early_init: zhaoxin::early, bsp_init: nop_bsp, init: zhaoxin::init },
    CpuDev { vendor: Vendor::Centaur, ident: &[b"CentaurHauls"], early_init: centaur::early, bsp_init: nop_bsp, init: centaur::init },
];

/// Unrecognised vendor: no hooks.
pub static DEFAULT_DEV: CpuDev =
    CpuDev { vendor: Vendor::Unknown, ident: &[], early_init: nop_early, bsp_init: nop_bsp, init: nop_init };

/// Device whose identification string matches `id`. # C: O(CPU_DEVS)
pub fn cpu_dev(id: &[u8; 12]) -> &'static CpuDev {
    CPU_DEVS.iter().find(|d| d.ident.iter().any(|s| *s == id)).unwrap_or(&DEFAULT_DEV)
}

/// Classify a leaf-0 identification string. # C: O(CPU_DEVS)
pub fn vendor_of(id: &[u8; 12]) -> Vendor { cpu_dev(id).vendor }

/// Device recorded for `v` by decode. # C: O(CPU_DEVS)
pub fn dev_of(v: Vendor) -> &'static CpuDev { CPU_DEVS.iter().find(|d| d.vendor == v).unwrap_or(&DEFAULT_DEV) }
