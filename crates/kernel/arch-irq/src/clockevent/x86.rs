// x86 LAPIC tick device: boot choice + calibration (BSP), per-CPU start,
// and the one programming entry the scheduler's deadline hook calls; the
// TSC-deadline and one-shot writes are this device's alone.

use core::sync::atomic::{AtomicU32, AtomicU8, Ordering::Relaxed};

use hal_x86_64::clocksource::{self as cs, Cs};
use hal_x86_64::cpucaps::{self, feature as f};

use super::choose::{self, CalSample, Mode, CAL_PRELOAD, HZ, LAPIC_CAL_LOOPS, TDCR_DIV_16, TDCR_DIV_MASK};
use crate::apicdef::{REG_LVT_TIMER, REG_TIMER_CUR, REG_TIMER_DIV, REG_TIMER_INIT};
use crate::lapic::regs::{read_register, write_register};

/// Packages the topology publishes (one; see the sysfs topology owner).
const TOPOLOGY_PACKAGES: u32 = 1;

static MODE: AtomicU8 = AtomicU8::new(Mode::None as u8);
static PERIOD: AtomicU32 = AtomicU32::new(0);
static C3STOP: AtomicU8 = AtomicU8::new(1);

const VECTOR: u32 = hal_x86_64::VEC_TIMER as u32;
const LVT_ONESHOT: u32 = 0;
const LVT_PERIODIC: u32 = 1 << 17;
const LVT_MODE_MASK: u32 = 3 << 17;
const LVT_MASKED: u32 = 1 << 16;

/// Chosen tick-device mode. # C: O(1)
pub fn mode() -> Mode { Mode::from_u8(MODE.load(Relaxed)) }
/// LAPIC input clocks per jiffy (0 in deadline mode). # C: O(1)
pub fn period() -> u32 { PERIOD.load(Relaxed) }
/// Whether the tick device stops in deep C-states. # C: O(1)
pub fn c3stop() -> bool { C3STOP.load(Relaxed) != 0 }

/// # SAFETY: LAPIC enabled on this CPU; caller owns its timer registers.
unsafe fn set_divide_16() -> bool {
    // SAFETY: per fn contract — the caller owns this CPU's LAPIC timer registers.
    unsafe {
        let Some(tdcr) = read_register(REG_TIMER_DIV) else { return false };
        write_register(REG_TIMER_DIV, (tdcr & !TDCR_DIV_MASK) | TDCR_DIV_16)
    }
}

/// Measure the LAPIC input clock over `LAPIC_CAL_LOOPS` jiffies timed by the
/// TSC, cross-checked by the PM timer when one is registered.
/// # SAFETY: BSP, IRQs masked, LAPIC enabled, TSC frequency known.
unsafe fn calibrate_hw() -> Option<choose::Calibration> {
    let khz = hal_x86_64::tsc_khz() as u64;
    if khz == 0 { return None; }
    // SAFETY: per fn contract — masked periodic count from the preload.
    unsafe {
        if !(set_divide_16() && write_register(REG_LVT_TIMER, VECTOR | LVT_PERIODIC | LVT_MASKED)
            && write_register(REG_TIMER_INIT, CAL_PRELOAD)) { return None; }
    }
    let pm_present = cs::desc(Cs::AcpiPm).is_some();
    let sample = || CalSample {
        // SAFETY: LAPIC enabled; the current-count read has no side effect.
        lapic: unsafe { read_register(REG_TIMER_CUR) }.unwrap_or(0),
        tsc: cs::read(Cs::Tsc),
        pm: if pm_present { cs::read(Cs::AcpiPm) as u32 } else { 0 },
    };
    let per_jiffy = khz * 1000 / HZ as u64;
    let mut start = cs::read(Cs::Tsc);
    let (mut s1, mut s2) = (CalSample::default(), CalSample::default());
    for i in 0..=LAPIC_CAL_LOOPS {
        while cs::read(Cs::Tsc).wrapping_sub(start) < per_jiffy { core::hint::spin_loop(); }
        start += per_jiffy;
        if i == 0 { s1 = sample(); } else if i == LAPIC_CAL_LOOPS { s2 = sample(); }
    }
    // SAFETY: per fn contract — stop the calibration count.
    unsafe { let _ = write_register(REG_TIMER_INIT, 0); }
    Some(choose::calibrate(s1, s2, pm_present))
}

/// Choose the tick device on the BSP: TSC-deadline when present, else a
/// one-shot LAPIC whose period comes from the TSC frequency source or a
/// calibration. # C: O(LAPIC_CAL_LOOPS jiffies) busy wait without a period
/// # SAFETY: BSP, IRQs masked, LAPIC enabled, clocksources registered,
/// before any AP starts.
unsafe fn init_boot() {
    let deadline = cpucaps::has(f::TSC_DEADLINE_TIMER);
    let mut period = cs::lapic_period_hint();
    let mut cal = None;
    // SAFETY: per fn contract — the caller owns this CPU's LAPIC timer registers.
    if !deadline && period == 0 { cal = unsafe { calibrate_hw() }; period = cal.map_or(0, |c| c.period); }
    let c = choose::choose(deadline, cpucaps::has(f::ARAT), period);
    PERIOD.store(if c.mode == Mode::Oneshot { period } else { 0 }, Relaxed);
    C3STOP.store(c.c3stop as u8, Relaxed);
    MODE.store(c.mode as u8, Relaxed);
    klog::write_raw(b"clockevent: ");
    klog::write_raw(c.mode.name().as_bytes());
    klog::write_raw(b" rating="); klog::write_dec_u64(c.rating as u64);
    klog::write_raw(if c.c3stop { b" c3stop" as &[u8] } else { b"" });
    if c.mode != Mode::Deadline {
        klog::write_raw(b" period="); klog::write_dec_u64(period as u64);
        klog::write_raw(b" bus_khz="); klog::write_dec_u64(period as u64 * HZ as u64 / 1000);
    }
    if let Some(cal) = cal {
        klog::write_raw(if cal.pm_referenced { b" pm-referenced" as &[u8] } else { b"" });
        klog::write_raw(b" cal_tsc_khz="); klog::write_dec_u64(cal.tsc_khz);
    }
    klog::write_raw(b"\n");
}

/// Boot time init on the BSP: register the platform counters as
/// clocksources (HPET from the ACPI table, PM timer from the FADT), register
/// and select the TSC clocksource, then choose the tick device.
/// # C: O(calibration windows)
/// # SAFETY: BSP, IRQs masked, LAPIC enabled, `hpet_va` maps the firmware
/// HPET block Device-attr, before any AP starts.
pub unsafe fn init_time(hpet_va: Option<u64>) {
    // SAFETY: per fn contract — the mapped firmware HPET and FADT PM block.
    unsafe {
        if let Some(va) = hpet_va { let _ = cs::init_hpet(va); }
        if let Some(port) = firmware::acpi::pm_timer_port() { let _ = cs::init_acpi_pm(port); }
    }
    cs::init_tsc_clocksource(TOPOLOGY_PACKAGES);
    // SAFETY: per fn contract — the caller owns this CPU's LAPIC timer registers.
    unsafe { init_boot(); }
}

/// Program a one-shot count for `deadline_ns`, entering one-shot mode
/// (divide-by-16, unmasked) first if the LVT is elsewhere.
/// # SAFETY: LAPIC enabled; caller owns this CPU's timer registers.
unsafe fn program_oneshot(deadline_ns: u64) -> bool {
    let delta = deadline_ns.saturating_sub(hal_x86_64::clocksource::monotonic_ns());
    let count = choose::delta_count(delta, period());
    let want = VECTOR | LVT_ONESHOT;
    // SAFETY: per fn contract — the caller owns this CPU's LAPIC timer registers.
    unsafe {
        let Some(lvt) = read_register(REG_LVT_TIMER) else { return false };
        if lvt & (0xff | LVT_MODE_MASK | LVT_MASKED) != want
            && !(set_divide_16() && write_register(REG_LVT_TIMER, want)) { return false; }
        write_register(REG_TIMER_INIT, count)
    }
}

/// Arm the TSC deadline for `deadline_ns`: the remaining interval converted
/// at the clocksource owner's `tsc_khz` and added to the current TSC.
/// # SAFETY: LAPIC enabled; caller owns this CPU's timer registers.
unsafe fn program_deadline(deadline_ns: u64) -> bool {
    let khz = cs::tsc_khz();
    // SAFETY: per fn contract — the LVT is put in deadline mode first.
    if khz == 0 || !unsafe { crate::lapic::timer_deadline_mode() } { return false; }
    let delta = deadline_ns.saturating_sub(cs::monotonic_ns());
    // SAFETY: the LVT timer was put in TSC-deadline mode above.
    unsafe { crate::lapic::timer_next_deadline(choose::deadline_cycles(delta, khz)); }
    true
}

/// Arm this CPU's tick device for `deadline_ns` (CLOCK_MONOTONIC). A failed
/// deadline transition or an uncalibrated device leaves a periodic tick
/// running so the CPU is never stranded without an interrupt.
/// # C: O(1)
/// # Ctx: local CPU, IRQs masked or timer IRQ
pub fn program(deadline_ns: u64) -> bool {
    let ok = match mode() {
        Mode::None => return false,
        // SAFETY: this CPU owns its enabled LAPIC timer.
        Mode::Deadline => unsafe { program_deadline(deadline_ns) },
        // SAFETY: this CPU owns its enabled LAPIC timer.
        Mode::Oneshot => unsafe { program_oneshot(deadline_ns) },
        Mode::Periodic => false,
    };
    if !ok {
        // SAFETY: this CPU owns its LAPIC timer; a running periodic tick is
        // left alone, since rewriting it restarts the period.
        unsafe { if !crate::lapic::timer_is_periodic() { let _ = crate::lapic::timer_periodic(choose::UNCALIBRATED_PERIOD_COUNT); } }
    }
    ok
}

/// Start this CPU's tick device at its next scheduler deadline (BSP before
/// the first user task, each AP at bring-up). # C: O(deadline selection)
pub fn start_local() { let _ = program(sched::timers::next_interrupt_deadline()); }
