use crate::clocksource::freq::*;
use crate::cpucaps::{CpuIdent, Vendor};
use crate::msr::{MSR_FSB_FREQ, MSR_IA32_PERF_STATUS, MSR_PLATFORM_INFO};

fn intel(model: u32, max_basic: u32) -> CpuIdent {
    CpuIdent { vendor: Vendor::Intel, family: 6, model, max_basic, ..CpuIdent::EMPTY }
}

fn no_msr(_: u32) -> Option<u64> { None }

#[test]
fn crystal_ratio_gives_tsc_and_lapic_period() {
    let mut id = intel(0x8e, 0x16);
    id.tsc_ratio = (2, 176, 24_000_000);
    let f = from_crystal(&id).expect("15h");
    assert_eq!((f.khz, f.known, f.reliable, f.lapic_period), (2_112_000, true, false, 240_000));
}

#[test]
fn crystal_without_hz_derives_from_base_and_is_not_known() {
    let mut id = intel(0x5e, 0x16);
    id.tsc_ratio = (2, 300, 0);
    id.base_mhz = 3600;
    let f = from_crystal(&id).expect("15h via 16h");
    assert_eq!((f.khz, f.known), (3_600_000, false));
    assert_eq!(f.lapic_period, 24_000 * 1000 / HZ);
}

#[test]
fn denverton_crystal_and_goldmont_reliability() {
    let mut id = intel(0x5f, 0x15);
    id.tsc_ratio = (1, 88, 0);
    assert_eq!(from_crystal(&id).map(|f| (f.khz, f.known)), Some((2_200_000, true)));
    let mut id = intel(0x5c, 0x15);
    id.tsc_ratio = (1, 88, 19_200_000);
    assert!(from_crystal(&id).expect("goldmont").reliable);
}

#[test]
fn cpuid_frequency_leaves_are_intel_only() {
    let mut id = intel(0x8e, 0x16);
    id.tsc_ratio = (2, 176, 24_000_000);
    id.base_mhz = 2100;
    id.vendor = Vendor::Amd;
    assert_eq!(from_crystal(&id), None);
    assert_eq!(from_cpuid_base(&id), 0);
    let f = determine(&id, no_msr, || 3_000_123);
    assert_eq!((f.khz, f.source, f.known), (3_000_123, FreqSource::Pit, false));
}

#[test]
fn order_is_hypervisor_crystal_base_msr_pit() {
    let mut id = intel(0x37, 0x16);
    let msr = |m: u32| match m { MSR_PLATFORM_INFO => Some(0x13 << 8), MSR_FSB_FREQ => Some(1), _ => None };
    assert_eq!(determine(&id, msr, || 1).source, FreqSource::Msr);
    id.base_mhz = 2100;
    assert_eq!(determine(&id, msr, || 1).source, FreqSource::CpuidBase);
    id.tsc_ratio = (2, 176, 24_000_000);
    assert_eq!(determine(&id, msr, || 1).source, FreqSource::Crystal);
    id.hyp_tsc_khz = 2_995_200;
    let f = determine(&id, msr, || panic!("PIT gate run with a platform frequency"));
    assert_eq!((f.khz, f.source, f.known, f.lapic_period), (2_995_200, FreqSource::Hypervisor, true, 0));
    assert_eq!(determine(&intel(0x37, 1), no_msr, || 0), TscFreq::NONE);
}

#[test]
fn atom_msr_tables() {
    // Bay Trail: ratio 0x13, FSB index 1 = 100 MHz exactly.
    let byt = |m: u32| match m { MSR_PLATFORM_INFO => Some(0x13 << 8), MSR_FSB_FREQ => Some(1), _ => None };
    let f = from_msr(&intel(0x37, 0xb), byt).expect("byt");
    assert_eq!((f.khz, f.known, f.reliable, f.lapic_period), (1_900_000, true, true, 100_000 * 1000 / HZ));
    // Bay Trail index 0 = 5/6 of 100 MHz, rounded to closest.
    let byt0 = |m: u32| match m { MSR_PLATFORM_INFO => Some(0x13 << 8), MSR_FSB_FREQ => Some(0), _ => None };
    assert_eq!(from_msr(&intel(0x37, 0xb), byt0).map(|f| f.khz), Some(1_583_333));
    // Penwell reads the ratio from PERF_STATUS bits 44:40 and a frequency table.
    let pnw = |m: u32| match m { MSR_IA32_PERF_STATUS => Some(0x10u64 << 40), MSR_FSB_FREQ => Some(5), _ => None };
    assert_eq!(from_msr(&intel(0x27, 0xb), pnw).map(|f| f.khz), Some(99_840 * 16));
    assert_eq!(from_msr(&intel(0x8e, 0x16), byt), None);
}

#[test]
fn reference_calibration_math() {
    // ~50 ms of the 3.579545 MHz PM timer over 150M TSC cycles ≈ 3 GHz.
    assert_eq!(khz_from_reference(150_000_000, 178_977, 3_579_545), 3_000_004);
    assert_eq!(khz_from_reference(1, 0, 3_579_545), 0);
}

#[test]
fn hpet_period_bounds() {
    use crate::clocksource::verify::*;
    assert_eq!(hpet_hz(10_000_000), Some(100_000_000));
    assert_eq!(hpet_hz(69_841_279), Some(14_318_179));
    assert_eq!(hpet_hz(HPET_MIN_PERIOD_FS - 1), None);
    assert_eq!(hpet_hz(HPET_MAX_PERIOD_FS + 1), None);
    assert_eq!(hpet_hz(0), None);
}

#[test]
fn pm_timer_consistency() {
    use crate::clocksource::verify::*;
    let mut v = 0u64;
    assert!(pm_consistent(|| { v = (v + 3) & 0xff_ffff; v }, |_| {}));
    // Wrap from near the top to below the wrap window is forward motion.
    let mut seq = [0xff_fff0u64, 0x10].into_iter().cycle();
    assert!(pm_consistent(|| seq.next().unwrap_or(0), |_| {}));
    // A stuck counter and a counter stepping back both fail.
    assert!(!pm_consistent(|| 42, |_| {}));
    let mut back = [0x8000u64, 0x7000].into_iter().cycle();
    assert!(!pm_consistent(|| back.next().unwrap_or(0), |_| {}));
}
