// TSC frequency, in the reference order (`20§12`): platform source first
// (hypervisor timing leaf, CPUID.15h crystal ratio), then the CPU frequency
// (CPUID.16h, Atom FSB MSRs, PIT gate); a hardware-reported frequency also
// yields the LAPIC timer period so the LAPIC needs no calibration. Pure: CPUID
// comes from the record, MSRs and the PIT through injected readers.

use crate::cpucaps::{CpuIdent, Vendor};

/// Tick rate the LAPIC timer period is expressed in; one jiffy is the
/// scheduler accounting tick (`TICK_NSEC`, 10 ms).
pub const HZ: u32 = 100;
const LEAF_TSC_CRYSTAL: u32 = 0x15;
const LEAF_FREQ: u32 = 0x16;
const FAMILY_P6: u32 = 6;
/// Atom models whose CPUID.15h needs model knowledge.
const MODEL_GOLDMONT: u32 = 0x5c;
const MODEL_GOLDMONT_D: u32 = 0x5f;
/// Denverton reports no crystal; its crystal is 25 MHz.
const GOLDMONT_D_CRYSTAL_KHZ: u32 = 25_000;

pub const MSR_FSB_FREQ: u32 = 0xcd;
pub const MSR_PLATFORM_INFO: u32 = 0xce;
pub const MSR_IA32_PERF_STATUS: u32 = 0x198;
/// Reference clock the Atom FSB multiplier/divider pairs scale.
const TSC_REFERENCE_KHZ: u32 = 100_000;

/// Where `tsc_khz` came from.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FreqSource { Hypervisor, Crystal, CpuidBase, Msr, Pit, Reference, None }

/// Determined TSC frequency and the facts derived with it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TscFreq {
    pub khz: u32,
    pub source: FreqSource,
    /// Hardware-reported frequency (`tsc_known_freq`).
    pub known: bool,
    /// No watchdog needed (`tsc_reliable`).
    pub reliable: bool,
    /// LAPIC timer input clocks per jiffy, when the frequency source names
    /// the LAPIC clock; 0 = calibrate.
    pub lapic_period: u32,
}

impl TscFreq {
    pub const NONE: TscFreq = TscFreq { khz: 0, source: FreqSource::None, known: false, reliable: false, lapic_period: 0 };
}

fn intel(id: &CpuIdent) -> bool { id.vendor == Vendor::Intel }

/// CPUID.15h crystal ratio (Intel). # C: O(1)
pub fn from_crystal(id: &CpuIdent) -> Option<TscFreq> {
    if !intel(id) || id.max_basic < LEAF_TSC_CRYSTAL { return None; }
    let (den, num, hz) = id.tsc_ratio;
    if num == 0 || den == 0 { return None; }
    let p6 = id.family == FAMILY_P6;
    let mut crystal_khz = hz / 1000;
    if crystal_khz == 0 && p6 && id.model == MODEL_GOLDMONT_D { crystal_khz = GOLDMONT_D_CRYSTAL_KHZ; }
    let known = crystal_khz != 0;
    if crystal_khz == 0 && id.max_basic >= LEAF_FREQ {
        crystal_khz = (id.base_mhz as u64 * 1000 * den as u64 / num as u64) as u32;
    }
    if crystal_khz == 0 { return None; }
    Some(TscFreq {
        khz: (crystal_khz as u64 * num as u64 / den as u64) as u32,
        source: FreqSource::Crystal, known,
        reliable: p6 && id.model == MODEL_GOLDMONT,
        lapic_period: (crystal_khz as u64 * 1000 / HZ as u64) as u32,
    })
}

/// CPUID.16h base frequency (Intel). # C: O(1)
pub fn from_cpuid_base(id: &CpuIdent) -> u32 {
    if !intel(id) || id.max_basic < LEAF_FREQ { return 0; }
    id.base_mhz.saturating_mul(1000)
}

/// One Atom FSB table: either a multiplier/divider of the 100 MHz reference
/// per FSB index, or a frequency per index.
struct FreqDesc { use_msr_plat: bool, muldiv: &'static [(u32, u32)], freqs: &'static [u32], mask: u32 }

const PNW: FreqDesc = FreqDesc { use_msr_plat: false, muldiv: &[], freqs: &[0, 0, 0, 0, 0, 99840, 0, 83200], mask: 0x07 };
const CLV: FreqDesc = FreqDesc { use_msr_plat: false, muldiv: &[], freqs: &[0, 133200, 0, 0, 0, 99840, 0, 83200], mask: 0x07 };
const BYT: FreqDesc = FreqDesc { use_msr_plat: true, muldiv: &[(5, 6), (1, 1), (4, 3), (7, 6), (4, 5)], freqs: &[], mask: 0x07 };
const CHT: FreqDesc = FreqDesc { use_msr_plat: true,
    muldiv: &[(5, 6), (1, 1), (4, 3), (7, 6), (4, 5), (14, 15), (9, 10), (8, 9), (7, 8)], freqs: &[], mask: 0x0f };
const TNG: FreqDesc = FreqDesc { use_msr_plat: true, muldiv: &[(0, 0), (1, 1), (4, 3)], freqs: &[], mask: 0x07 };
const ANN: FreqDesc = FreqDesc { use_msr_plat: true, muldiv: &[(5, 6), (1, 1), (4, 3), (1, 1)], freqs: &[], mask: 0x0f };
const LGM: FreqDesc = FreqDesc { use_msr_plat: true, muldiv: &[], freqs: &[78000; 16], mask: 0x0f };

/// Family-6 Atom models with an FSB frequency table.
const MSR_MODELS: [(u32, &FreqDesc); 7] = [
    (0x27, &PNW), (0x35, &CLV), (0x37, &BYT), (0x4a, &TNG), (0x4c, &CHT), (0x5a, &ANN), (0x75, &LGM),
];

const fn div_round_closest(n: u64, d: u64) -> u64 { (n + d / 2) / d }

/// Atom FSB-ratio frequency (`MSR_FSB_FREQ` × bus ratio). `rdmsr` returns
/// `None` for an MSR that faults. # C: O(1)
pub fn from_msr(id: &CpuIdent, mut rdmsr: impl FnMut(u32) -> Option<u64>) -> Option<TscFreq> {
    if !intel(id) || id.family != FAMILY_P6 { return None; }
    let desc = MSR_MODELS.iter().find(|(m, _)| *m == id.model)?.1;
    let ratio = if desc.use_msr_plat { (rdmsr(MSR_PLATFORM_INFO)? >> 8) & 0xff }
                else { (rdmsr(MSR_IA32_PERF_STATUS)? >> 40) & 0x1f };
    let index = (rdmsr(MSR_FSB_FREQ)? as u32 & desc.mask) as usize;
    let (freq, khz) = match desc.muldiv.get(index) {
        Some(&(mul, div)) if div != 0 => {
            let tscref = TSC_REFERENCE_KHZ as u64 * mul as u64;
            (div_round_closest(tscref, div as u64), div_round_closest(tscref * ratio, div as u64))
        }
        _ => { let f = desc.freqs.get(index).copied().unwrap_or(0) as u64; (f, f * ratio) }
    };
    if khz == 0 { return None; }
    Some(TscFreq { khz: khz as u32, source: FreqSource::Msr, known: true, reliable: true,
        lapic_period: (freq * 1000 / HZ as u64) as u32 })
}

/// Full early determination: platform frequency (hypervisor, then CPUID.15h),
/// else CPU frequency (CPUID.16h, MSR, PIT). A platform frequency is
/// authoritative, so the CPU chain runs only without one. # C: O(1) + `pit`
pub fn determine(id: &CpuIdent, rdmsr: impl FnMut(u32) -> Option<u64>, pit: impl FnOnce() -> u32) -> TscFreq {
    let platform = if id.hyp_tsc_khz != 0 {
        Some(TscFreq { khz: id.hyp_tsc_khz, source: FreqSource::Hypervisor, known: true, reliable: false, lapic_period: 0 })
    } else { from_crystal(id) };
    if let Some(f) = platform { return f; }
    let base = from_cpuid_base(id);
    if base != 0 { return TscFreq { khz: base, source: FreqSource::CpuidBase, ..TscFreq::NONE }; }
    if let Some(f) = from_msr(id, rdmsr) { return f; }
    let khz = pit();
    if khz != 0 { return TscFreq { khz, source: FreqSource::Pit, ..TscFreq::NONE }; }
    TscFreq::NONE
}

/// TSC kHz from `ref_hz` reference ticks over `tsc_delta` cycles. # C: O(1)
pub fn khz_from_reference(tsc_delta: u64, ref_delta: u64, ref_hz: u64) -> u32 {
    if ref_delta == 0 { return 0; }
    (tsc_delta as u128 * ref_hz as u128 / ref_delta as u128 / 1000).min(u32::MAX as u128) as u32
}
