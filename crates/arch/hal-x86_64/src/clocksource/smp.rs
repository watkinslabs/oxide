// Live inter-CPU TSC state (`20§12.4`): per-CPU `TSC_ADJUST`, the warp test
// between a CPU coming up and the first online CPU, and the watchdog's
// per-round remote skew check. A failure goes through the owner's one
// demotion path (`mark_tsc_unstable`). Transport (the call-function queue)
// and topology belong to the caller.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering::*};

use super::rating::MASK_TSC;
use super::sync::{self, Adjust, AdjustStep, Warp};
use super::watchdog::{self as wd, Skew};
use super::{hw, live, tsc};
use crate::cpucaps::{self, feature as f};

static WARP: Warp = Warp::new();
static ADJUST: [Adjust; hal::MAX_CPUS] = [const { Adjust::new() }; hal::MAX_CPUS];
static SKEW: [Skew; hal::MAX_CPUS] = [const { Skew::new() }; hal::MAX_CPUS];
/// Remote CPU the previous watchdog round checked.
static SKEW_CPU: AtomicU32 = AtomicU32::new(0);
/// TSCs assumed unsynchronized at registration (`rating::tsc_unsynchronized`).
static UNSYNCED: AtomicBool = AtomicBool::new(false);
static DIFFERS_WARNED: AtomicBool = AtomicBool::new(false);
/// Warp-test call argument: target CPU in the low half, sibling flag above.
const ARG_SIBLING: u64 = 1 << 32;

/// Record the registration-time synchronization verdict. # C: O(1)
pub(super) fn set_unsynchronized(v: bool) { UNSYNCED.store(v, Relaxed); }

fn adjust_of(cpu: u32) -> Option<&'static Adjust> { ADJUST.get(cpu as usize) }

fn log_cpu(pre: &[u8], cpu: u32, mid: &[u8], v: i64, post: &[u8]) {
    klog::write_raw(pre); klog::write_dec_u64(cpu as u64); klog::write_raw(mid);
    if v < 0 { klog::write_raw(b"-"); }
    klog::write_dec_u64(v.unsigned_abs()); klog::write_raw(post);
}

/// Boot CPU: record `TSC_ADJUST`, force a nonzero firmware value to 0.
/// # C: O(1)
/// # Ctx: BSP boot, IRQs masked
pub fn adjust_boot(cpu: u32) {
    let (Some(cur), true) = (adjust_of(cpu), cpucaps::has(f::TSC_ADJUST)) else { return };
    let Some(bootval) = hw::tsc_adjust() else { return };
    if let AdjustStep::First { write: Some(v) } = sync::store_and_check(cur, None, bootval, true, false) {
        log_cpu(b"[Firmware Bug]: TSC ADJUST: CPU", cpu, b": ", bootval, b" force to 0\n");
        hw::set_tsc_adjust(v);
    }
}

/// Secondary: record `TSC_ADJUST`; with a package sibling, take its value
/// and skip the warp test (`true`). # C: O(1)
fn adjust_secondary(cpu: u32, sibling: Option<u32>) -> bool {
    let (Some(cur), true) = (adjust_of(cpu), cpucaps::has(f::TSC_ADJUST)) else { return false };
    let Some(bootval) = hw::tsc_adjust() else { return false };
    match sync::store_and_check(cur, sibling.and_then(adjust_of), bootval, false, false) {
        AdjustStep::Sibling { write, differs } => {
            if differs && !DIFFERS_WARNED.swap(true, Relaxed) {
                klog::write_raw(b"[Firmware Bug]: TSC ADJUST differs within socket(s), fixing all errors\n");
            }
            if let Some(v) = write { hw::set_tsc_adjust(v); }
            true
        }
        _ => false,
    }
}

fn window(sibling: bool) -> u64 {
    tsc::tsc_khz() as u64 * if sibling { sync::WINDOW_SIBLING_MS } else { sync::WINDOW_ALONE_MS }
}

/// Call argument for the source side of `cpu`'s warp test. # C: O(1)
pub const fn sync_arg(cpu: u32, sibling: bool) -> u64 { cpu as u64 | if sibling { ARG_SIBLING } else { 0 } }

/// CPU coming up (`cpu`, package sibling `sibling` online): skip when the
/// TSCs are known unsynchronized, a sibling's `TSC_ADJUST` already aligns
/// this one, or the TSC is reliable; else ask the first online CPU to run
/// the source side (`call_source(arg)`) and run the target side.
/// # C: O(runs × window)
/// # Ctx: AP bring-up, IRQs masked, before the CPU is marked online
pub fn sync_target(cpu: u32, sibling: Option<u32>, call_source: impl FnOnce(u64)) {
    if UNSYNCED.load(Relaxed) || live::is_unstable(super::Cs::Tsc) { return; }
    if adjust_secondary(cpu, sibling) || cpucaps::has(f::TSC_RELIABLE) { return; }
    call_source(sync_arg(cpu, sibling.is_some()));
    let cur = adjust_of(cpu);
    sync::target(&WARP, window(sibling.is_some()), &mut hw::tsc_ordered, &mut |warp| {
        let Some(cur) = cur else { return };
        let v = cur.adjusted.fetch_add(warp, Relaxed) + warp;
        log_cpu(b"TSC ADJUST compensate: CPU", cpu, b" observed warp ", warp, b"\n");
        hw::set_tsc_adjust(v);
    });
}

/// Source side, run on the first online CPU from the target's call.
/// # C: O(runs × window)
/// # Ctx: call-function drain, IRQs masked
pub fn sync_source(arg: u64) {
    let (cpu, sibling) = (arg as u32, arg & ARG_SIBLING != 0);
    let runs = if cpucaps::has(f::TSC_ADJUST) { sync::RUNS_ADJUST } else { sync::RUNS_PLAIN };
    let me = <crate::X86CpuOps as hal::CpuOps>::current_cpu();
    match sync::source(&WARP, runs, window(sibling), &mut hw::tsc_ordered) {
        None => {
            klog::write_raw(b"TSC synchronization [CPU#"); klog::write_dec_u64(me as u64);
            klog::write_raw(b" -> CPU#"); klog::write_dec_u64(cpu as u64); klog::write_raw(b"]: passed\n");
        }
        Some(fail) => {
            klog::write_raw(b"TSC synchronization [CPU#"); klog::write_dec_u64(me as u64);
            klog::write_raw(b" -> CPU#"); klog::write_dec_u64(cpu as u64);
            klog::write_raw(b"]:\nMeasured "); klog::write_dec_u64(fail.max_warp);
            klog::write_raw(b" cycles TSC warp between CPUs, turning off TSC clock.\n");
            if fail.random { klog::write_raw(b"TSC warped randomly between CPUs\n"); }
            live::mark_tsc_unstable(b"check_tsc_sync_source failed");
        }
    }
}

/// Watchdog round on `me`: hand-shake with the next online CPU after the
/// last one checked. `kick` queues `skew_remote` there (false: not sent).
/// Returns the remote CPU and the result code; `None` when the next CPU is
/// this one. # C: bounded by `SKEW_TIMEOUT_NS`
/// # Ctx: timekeeping tick, IRQs masked
pub(super) fn skew_round(me: u32, online: &[u64], kick: &mut dyn FnMut(u32) -> bool) -> Option<(u32, u8, [u64; 2])> {
    let next = wd::next_cpu_wrap(online, SKEW_CPU.load(Relaxed))?;
    SKEW_CPU.store(next, Relaxed);
    if next == me { return None; }
    let s = SKEW.get(next as usize)?;
    if s.busy() { return Some((next, wd::SKEW_TIMEOUT, [0; 2])); }
    s.arm();
    if !kick(next) { s.queued.store(false, Release); return Some((next, wd::SKEW_TIMEOUT, [0; 2])); }
    wd::skew_half(s, 0, MASK_TSC, &mut hw::tsc_ordered, &mut live::monotonic_ns);
    Some((next, s.result.load(Acquire), [s.ts[0].load(Acquire), s.ts[1].load(Acquire)]))
}

/// Remote half of the watchdog skew check, run from the call. # C: bounded
/// # Ctx: call-function drain, IRQs masked
pub fn skew_remote() {
    let me = <crate::X86CpuOps as hal::CpuOps>::current_cpu();
    if let Some(s) = SKEW.get(me as usize) { wd::skew_remote(s, MASK_TSC, &mut hw::tsc_ordered, &mut live::monotonic_ns); }
}
