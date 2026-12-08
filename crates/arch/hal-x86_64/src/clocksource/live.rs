// The live clocksource set: registration, current selection, the monotonic
// read every `X86TimerOps::monotonic_ns` caller goes through, the
// accumulation that keeps a narrow counter from wrapping between reads, and
// the watchdog (frequency + inter-CPU skew) run from the timekeeping tick
// (`20§12`).
//
// The current source and its base are published through a two-copy latch:
// a reader picks the copy the sequence count names and retries only if the
// count moved, so a reader interrupting a writer on its own CPU (NMI)
// still completes.

use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering::*};

use super::hw;
use super::rating::{self, Cs, Desc, N_CS};
use super::watchdog::{self, WdResult, WdState};

const F_REGISTERED: u8 = 1 << 0;
const F_MUST_VERIFY: u8 = 1 << 1;

static FLAGS: [AtomicU8; N_CS] = [const { AtomicU8::new(0) }; N_CS];
static HZ: [AtomicU64; N_CS] = [const { AtomicU64::new(0) }; N_CS];
static UNSTABLE: AtomicU8 = AtomicU8::new(0);
static HPET_VA: AtomicU64 = AtomicU64::new(0);
static PM_PORT: AtomicU32 = AtomicU32::new(0);

/// Latch: `[cs, base_ns, base_cycles]`, two copies.
static SEQ: AtomicU32 = AtomicU32::new(0);
static LATCH: [[AtomicU64; 3]; 2] = [const { [const { AtomicU64::new(0) }; 3] }; 2];
/// Single writer of the latch and the watchdog state.
static WRITER: AtomicBool = AtomicBool::new(false);

static WD_ARMED: AtomicBool = AtomicBool::new(false);
static WD_LAST: AtomicU64 = AtomicU64::new(0);
static CS_LAST: AtomicU64 = AtomicU64::new(0);
static WD_NEXT_NS: AtomicU64 = AtomicU64::new(0);
static WD_RESET: AtomicBool = AtomicBool::new(false);

/// Raw counter of `cs`. # C: O(1)
pub fn read(cs: Cs) -> u64 {
    match cs {
        Cs::Tsc => hw::tsc(),
        Cs::Hpet => hw::mmio32(HPET_VA.load(Relaxed) + hw::HPET_COUNTER) as u64,
        Cs::AcpiPm => (hw::port32(PM_PORT.load(Relaxed) as u16) as u64) & rating::MASK_ACPI_PM,
    }
}

/// Registered description of `cs`. # C: O(1)
pub fn desc(cs: Cs) -> Option<Desc> {
    let f = FLAGS[cs as usize].load(Acquire);
    if f & F_REGISTERED == 0 { return None; }
    let hz = HZ[cs as usize].load(Relaxed);
    Some(match cs {
        Cs::Tsc => Desc::tsc(hz, f & F_MUST_VERIFY != 0),
        Cs::Hpet => Desc::hpet(hz),
        Cs::AcpiPm => Desc::acpi_pm(),
    })
}

fn descs() -> [Option<Desc>; N_CS] { rating::ALL.map(desc) }

fn publish(cs: Cs, hz: u64, flags: u8) {
    HZ[cs as usize].store(hz, Relaxed);
    FLAGS[cs as usize].store(flags | F_REGISTERED, Release);
}

/// Register the HPET main counter. # C: O(1)
/// # SAFETY: `va` maps the HPET register block Device-attr for the kernel's
/// lifetime and the main counter is running.
pub unsafe fn register_hpet(va: u64, hz: u64) { HPET_VA.store(va, Relaxed); publish(Cs::Hpet, hz, 0); }

/// Register the ACPI PM timer at I/O `port`. # C: O(1)
/// # SAFETY: `port` is the FADT PM timer block.
pub unsafe fn register_acpi_pm(port: u16) { PM_PORT.store(port as u32, Relaxed); publish(Cs::AcpiPm, rating::PMTMR_HZ, 0); }

/// Register the TSC at the calibrated rate; `must_verify` puts it under the
/// watchdog. # C: O(1)
pub fn register_tsc(must_verify: bool) {
    let khz = super::tsc::tsc_khz() as u64;
    if khz == 0 { return; }
    publish(Cs::Tsc, khz * 1000, if must_verify { F_MUST_VERIFY } else { 0 });
}

/// Source the monotonic clock reads now. # C: O(1)
pub fn current() -> Cs { Cs::from_u8(LATCH[(SEQ.load(Acquire) & 1) as usize][0].load(Relaxed) as u8) }

/// Whether `cs` was marked unstable. # C: O(1)
pub fn is_unstable(cs: Cs) -> bool { UNSTABLE.load(Relaxed) & cs.bit() != 0 }

/// Monotonic nanoseconds from the current source. Before any switch the
/// TSC is read from cycle zero, which the TSC-only kernel always did.
/// # C: O(1)
/// # Ctx: any, including NMI
pub fn monotonic_ns() -> u64 {
    let khz = super::tsc::tsc_khz();
    loop {
        let s = SEQ.load(Acquire);
        let l = &LATCH[(s & 1) as usize];
        let (cs, base_ns, base_cyc) = (l[0].load(Relaxed), l[1].load(Relaxed), l[2].load(Relaxed));
        fence(Acquire);
        if SEQ.load(Relaxed) != s { continue; }
        let cs = Cs::from_u8(cs as u8);
        let now = read(cs);
        return match cs {
            Cs::Tsc if khz == 0 => 0,
            Cs::Tsc => base_ns + hal::time::counter_ns(now.wrapping_sub(base_cyc), khz),
            _ => base_ns + desc(cs).map_or(0, |d| d.cyc2ns(base_cyc, now)),
        };
    }
}

fn latch_write(v: [u64; 3]) {
    for half in 0..2 {
        SEQ.fetch_add(1, Relaxed);
        fence(SeqCst);
        for (slot, val) in LATCH[half].iter().zip(v) { slot.store(val, Relaxed); }
        fence(SeqCst);
    }
}

fn try_writer() -> bool { WRITER.compare_exchange(false, true, Acquire, Relaxed).is_ok() }
fn release_writer() { WRITER.store(false, Release); }

/// Switch to `to`, continuing from the current reading. Writer held.
fn switch_locked(to: Cs) {
    let now = monotonic_ns();
    latch_write([to as u64, now, read(to)]);
    klog::write_raw(b"clocksource: Switched to clocksource ");
    klog::write_raw(to.name().as_bytes());
    klog::write_raw(b"\n");
}

/// Re-select: switch when the best source differs from the current one.
/// # C: O(N_CS)
/// # Ctx: IRQs masked
pub fn select() {
    if !try_writer() { return; }
    if let Some(best) = rating::best(&descs(), UNSTABLE.load(Relaxed)) {
        if best != current() { switch_locked(best); }
    }
    release_writer();
}

/// Mark the TSC unstable (`reason` is logged); the next `select` demotes it.
/// # C: O(1)
pub fn mark_tsc_unstable(reason: &'static [u8]) {
    if UNSTABLE.fetch_or(Cs::Tsc.bit(), AcqRel) & Cs::Tsc.bit() != 0 { return; }
    klog::write_raw(b"tsc: Marking TSC unstable due to ");
    klog::write_raw(reason);
    klog::write_raw(b"\n");
}

/// Drop the watchdog references (resume: counters may have restarted).
/// # C: O(1)
pub fn resume() { WD_RESET.store(true, Release); }

/// Timekeeping tick, timekeeper CPU: watchdog (frequency, then skew
/// against the next CPU in `online` via `kick`), re-selection, and an
/// accumulation step that keeps a narrow counter's delta in range.
/// # C: O(FREQ_RETRIES) + one bounded skew handshake
/// # Ctx: timer IRQ, IRQs masked
pub fn tick(now_ns: u64, online: &[u64], kick: &mut dyn FnMut(u32) -> bool) {
    if now_ns >= WD_NEXT_NS.load(Relaxed) {
        WD_NEXT_NS.store(now_ns + watchdog::INTERVAL_NS, Relaxed);
        run_watchdog(online, kick);
    }
    select();
    let cs = current();
    if cs == Cs::Tsc || !try_writer() { return; }
    let base = &LATCH[(SEQ.load(Acquire) & 1) as usize];
    let d = desc(cs);
    if let Some(d) = d {
        if read(cs).wrapping_sub(base[2].load(Relaxed)) & d.mask > d.mask >> 2 {
            latch_write([cs as u64, monotonic_ns(), read(cs)]);
        }
    }
    release_writer();
}

fn run_watchdog(online: &[u64], kick: &mut dyn FnMut(u32) -> bool) {
    let all = descs();
    let (Some(cs), Some(wd_cs)) = (all[Cs::Tsc as usize], rating::watchdog(&all)) else { return };
    if !cs.must_verify || is_unstable(Cs::Tsc) || wd_cs == Cs::Tsc { return; }
    let Some(wd) = all[wd_cs as usize] else { return };
    let mut st = WdState { armed: WD_ARMED.load(Relaxed), wd_last: WD_LAST.load(Relaxed), cs_last: CS_LAST.load(Relaxed) };
    let reset = WD_RESET.swap(false, AcqRel);
    let r = watchdog::check(&mut st, &cs, &wd, reset, || (read(wd_cs), read(Cs::Tsc), read(wd_cs)));
    WD_ARMED.store(st.armed, Relaxed); WD_LAST.store(st.wd_last, Relaxed); CS_LAST.store(st.cs_last, Relaxed);
    if let WdResult::Skewed { wd_ns, cs_ns } = r {
        klog::write_raw(b"clocksource: Marking clocksource tsc unstable due to frequency skew\nclocksource: watchdog ");
        klog::write_raw(wd_cs.name().as_bytes());
        klog::write_raw(b" interval ns="); klog::write_dec_u64(wd_ns);
        klog::write_raw(b" tsc interval ns="); klog::write_dec_u64(cs_ns);
        klog::write_raw(b"\n");
        mark_tsc_unstable(b"clocksource watchdog");
        return;
    }
    if r != WdResult::Success { return; }
    let me = <crate::X86CpuOps as hal::CpuOps>::current_cpu();
    if let Some((cpu, watchdog::SKEW_SKEWED, ts)) = super::smp::skew_round(me, online, kick) {
        klog::write_raw(b"clocksource: Marking clocksource tsc unstable due to inter CPU skew\nclocksource: CPU");
        klog::write_dec_u64(me as u64); klog::write_raw(b" "); klog::write_dec_u64(ts[0]);
        klog::write_raw(b" CPU"); klog::write_dec_u64(cpu as u64); klog::write_raw(b" "); klog::write_dec_u64(ts[1]);
        klog::write_raw(b" (cycles)\n");
        mark_tsc_unstable(b"clocksource watchdog");
    }
}

#[cfg(test)]
pub(super) fn reset_for_test() {
    for i in 0..N_CS { FLAGS[i].store(0, Relaxed); HZ[i].store(0, Relaxed); hw::FAKE[i].store(0, Relaxed); }
    UNSTABLE.store(0, Relaxed);
    latch_write([0, 0, 0]);
    WD_ARMED.store(false, Relaxed); WD_NEXT_NS.store(0, Relaxed); WD_RESET.store(false, Relaxed);
}
