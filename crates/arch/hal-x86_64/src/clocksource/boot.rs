// Boot steps of the clocksource owner: early TSC frequency (BSP entry, before
// ACPI) and the TSC clocksource registration once HPET/PM timer are known.

use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

use super::freq::{self, FreqSource, TscFreq};
use super::rating::{self, Cs, TscTrust};
use super::{hw, live, verify};
use crate::cpucaps::{self, feature as f};

/// LAPIC timer clocks per jiffy named by the TSC frequency source; 0 =
/// the LAPIC must be calibrated.
static LAPIC_PERIOD_HINT: AtomicU32 = AtomicU32::new(0);
/// Reference window for the late TSC calibration.
const REF_WINDOW_NS: u64 = 50_000_000;
/// Reads allowed for an HPET configuration register still reading all-ones
/// (firmware emulation initialising on first access).
const HPET_CFG_WAIT_READS: u32 = 1000;
/// Spin iterations standing in for a microsecond before the TSC rate is known.
const SPINS_PER_US: u64 = 1000;

/// LAPIC period hint from the TSC frequency source. # C: O(1)
pub fn lapic_period_hint() -> u32 { LAPIC_PERIOD_HINT.load(Relaxed) }

/// Install a determined frequency: rate, record bits, LAPIC hint. # C: O(1)
pub fn apply(fr: &TscFreq) {
    super::tsc::set_khz(fr.khz);
    if fr.known { cpucaps::set(f::TSC_KNOWN_FREQ); }
    if fr.reliable { cpucaps::set(f::TSC_RELIABLE); }
    LAPIC_PERIOD_HINT.store(fr.lapic_period, Relaxed);
    klog::write_raw(b"tsc: Detected TSC kHz=");
    klog::write_dec_u64(fr.khz as u64);
    klog::write_raw(match fr.source {
        FreqSource::Hypervisor => b" (hypervisor)\n" as &[u8], FreqSource::Crystal => b" (cpuid 15h)\n",
        FreqSource::CpuidBase => b" (cpuid 16h)\n", FreqSource::Msr => b" (msr)\n", FreqSource::Pit => b" (pit)\n",
        FreqSource::Reference => b" (hpet/pm timer)\n", FreqSource::None => b" (none)\n",
    });
}

/// Early TSC frequency on the BSP: CPUID record, Atom MSRs, PIT gate.
/// # C: O(1) + one PIT window
/// # SAFETY: BSP boot, IRQs masked, legacy PIT present or absent (a dead
/// PIT returns 0), capability record published.
#[cfg(all(target_arch = "x86_64", target_os = "oxide-kernel"))]
pub unsafe fn init_tsc_freq() {
    // SAFETY: per fn contract — BSP-only boot window; rdmsr_safe recovers
    // the #GP of an absent MSR, and the PIT gate is the boot-only method.
    let fr = freq::determine(cpucaps::ident(), |m| unsafe { crate::cpu::rdmsr_safe(m) },
        super::tsc::pit_calibrate_khz);
    if fr.khz != 0 { apply(&fr); }
}

/// Late TSC calibration against a registered reference when the early
/// sources gave nothing. # C: O(REF_WINDOW_NS) busy wait
/// # Ctx: BSP boot, IRQs masked
pub fn calibrate_against_reference() -> bool {
    let Some((cs, d)) = [Cs::Hpet, Cs::AcpiPm].into_iter().find_map(|c| live::desc(c).map(|d| (c, d))) else { return false };
    let (r0, t0) = (live::read(cs), live::read(Cs::Tsc));
    let mut r1 = r0;
    while d.cyc2ns(r0, r1) < REF_WINDOW_NS { core::hint::spin_loop(); r1 = live::read(cs); }
    let t1 = live::read(Cs::Tsc);
    let khz = freq::khz_from_reference(t1.wrapping_sub(t0), r1.wrapping_sub(r0) & d.mask, d.hz);
    if khz == 0 { return false; }
    apply(&TscFreq { khz, source: FreqSource::Reference, ..TscFreq::NONE });
    true
}

/// Register the TSC clocksource with its trust properties and select the
/// current source. `packages` is the system package count. # C: O(N_CS)
/// # Ctx: BSP boot, IRQs masked, HPET/PM timer registered
pub fn init_tsc_clocksource(packages: u32) {
    if super::tsc::tsc_khz() == 0 && !calibrate_against_reference() {
        live::mark_tsc_unstable(b"could not calculate TSC khz");
        cpucaps::clear(f::TSC_DEADLINE_TIMER);
    }
    let t = TscTrust {
        constant: cpucaps::has(f::CONSTANT_TSC), nonstop: cpucaps::has(f::NONSTOP_TSC),
        tsc_adjust: cpucaps::has(f::TSC_ADJUST), reliable: cpucaps::has(f::TSC_RELIABLE),
        intel: cpucaps::ident().vendor == cpucaps::Vendor::Intel, packages,
    };
    super::smp::adjust_boot(<crate::X86CpuOps as hal::CpuOps>::current_cpu());
    super::smp::set_unsynchronized(rating::tsc_unsynchronized(t));
    if rating::tsc_unsynchronized(t) { live::mark_tsc_unstable(b"TSCs unsynchronized"); }
    live::register_tsc(rating::tsc_must_verify(t));
    live::select();
    klog::write_raw(b"clocksource: current=");
    klog::write_raw(live::current().name().as_bytes());
    klog::write_raw(if live::desc(Cs::Tsc).is_some_and(|d| d.must_verify) { b" tsc watchdog=on\n" as &[u8] } else { b" tsc watchdog=off\n" });
}

/// Busy-wait `us` microseconds on the TSC (spin count before calibration).
fn delay_us(us: u32) {
    let khz = super::tsc::tsc_khz() as u64;
    if khz == 0 { for _ in 0..us as u64 * SPINS_PER_US { core::hint::spin_loop(); } return; }
    let start = hw::tsc();
    while hw::tsc().wrapping_sub(start) < us as u64 * khz / 1000 { core::hint::spin_loop(); }
}

/// Validate, restart and register the HPET main counter at `va`.
/// # C: O(HPET_COUNTING_TSC_CYCLES)
/// # SAFETY: `va` maps the firmware-reported HPET block Device-attr for the
/// kernel's lifetime; BSP boot, IRQs masked, nothing else drives the HPET.
pub unsafe fn init_hpet(va: u64) -> bool {
    let cfg_reg = va + hw::HPET_CFG;
    let mut cfg = hw::mmio32(cfg_reg);
    for _ in 0..HPET_CFG_WAIT_READS { if cfg != u32::MAX { break; } cfg = hw::mmio32(cfg_reg); }
    if cfg == u32::MAX { klog::write_raw(b"hpet: config register unreadable; disabled\n"); return false; }
    let Some(hz) = verify::hpet_hz(hw::mmio32(va + hw::HPET_PERIOD)) else {
        klog::write_raw(b"hpet: invalid period; disabled\n"); return false;
    };
    hw::mmio32_write(cfg_reg, cfg & !hw::HPET_CFG_ENABLE);
    hw::mmio32_write(va + hw::HPET_COUNTER, 0);
    hw::mmio32_write(va + hw::HPET_COUNTER + 4, 0);
    hw::mmio32_write(cfg_reg, cfg | hw::HPET_CFG_ENABLE);
    let (t1, start) = (hw::mmio32(va + hw::HPET_COUNTER), hw::tsc());
    while hw::mmio32(va + hw::HPET_COUNTER) == t1 {
        if hw::tsc().wrapping_sub(start) >= verify::HPET_COUNTING_TSC_CYCLES {
            klog::write_raw(b"hpet: counter not counting; disabled\n"); return false;
        }
    }
    // SAFETY: per fn contract; the counter was just shown to run.
    unsafe { live::register_hpet(va, hz); }
    true
}

/// Verify and register the ACPI PM timer at I/O `port`.
/// # C: O(PM_MONOTONICITY_CHECKS × PM_READ_CHECKS)
/// # SAFETY: `port` is the FADT PM timer block.
pub unsafe fn init_acpi_pm(port: u16) -> bool {
    let read = || (hw::port32(port) as u64) & rating::MASK_ACPI_PM;
    if !verify::pm_consistent(read, delay_us) {
        klog::write_raw(b"acpi_pm: PM-Timer failed consistency check; disabled\n"); return false;
    }
    // SAFETY: per fn contract — `port` is the FADT PM timer block.
    unsafe { live::register_acpi_pm(port); }
    true
}
