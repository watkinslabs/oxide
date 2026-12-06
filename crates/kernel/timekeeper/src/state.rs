// Canonical timekeeper state behind a seqlock (Linux `tk_core.seq`).
//
// This was a plain `Spinlock`, which made every clock read an acquisition of a
// lock that BOTH the timer ISR and syscalls take: `vvar::publish` runs in the
// tick and calls `realtime_ns`, while `clock_gettime`/`settimeofday` take the
// same lock in process context. A tick landing on a CPU whose syscall already
// held it deadlocks that CPU (`06§3.1`; lockdep reported the class as `Timer`,
// `skizm.md` 3.1 #3).
//
// Linux's answer is a seqcount, and it is the right one here: reads outnumber
// writes by orders of magnitude, the state is four `Copy` scalars, and readers
// must be callable from hard-IRQ context. `SeqLock::read` acquires nothing, so
// the ISR can never block on a writer. Writers mask interrupts (enforced by
// `SeqLock::write`'s `IrqGate` parameter) so an ISR reader can never spin on a
// half-finished update it interrupted.

use core::sync::atomic::{AtomicU64, Ordering};
use sync::{SeqLock, Timer as TimerLock};

pub use crate::model::{ClockSnapshot, TimeError, MAX_TAI_OFFSET};
use crate::model::ClockState;
use crate::platform::Irq;

static CLOCK: SeqLock<ClockState, TimerLock> = SeqLock::new(ClockState::ZERO);
static COARSE_REALTIME_NS: AtomicU64 = AtomicU64::new(0);

/// Snapshot canonical timekeeper adjustment state. # C: O(1)
pub fn snapshot() -> ClockSnapshot { CLOCK.read().snapshot() }

/// The counter reading a clock computation should use: the raw counter while
/// running, the reading frozen at suspend while asleep (`32a§7`).
fn source_ns() -> u64 {
    if crate::suspend::timekeeping_suspended() { crate::suspend::frozen_monotonic_ns() }
    else { crate::platform::raw_monotonic_ns() }
}

/// Current CLOCK_MONOTONIC in nanoseconds.
///
/// Excludes every interval the machine spent asleep, which is what separates
/// it from CLOCK_BOOTTIME. The raw counter keeps running across a sleep on
/// this hardware, so the accumulated sleep is subtracted here rather than
/// hoped away.
/// # C: O(1)
/// # Ctx: any, including hard IRQ (lock-free seqlock read)
pub fn monotonic_ns() -> u64 { source_ns().saturating_sub(CLOCK.read().suspend_ns) }

/// Current CLOCK_REALTIME in Unix-epoch nanoseconds. # C: O(1)
/// # Ctx: any, including hard IRQ (lock-free seqlock read)
pub fn realtime_ns() -> u64 {
    let c = CLOCK.read();
    c.realtime(source_ns().saturating_sub(c.suspend_ns))
}

/// Last tick's CLOCK_REALTIME snapshot. Linux's coarse clocks and inode
/// timestamp fast path share this tick-maintained value instead of sampling
/// the architecture counter for every reader. # C: O(1)
pub fn coarse_realtime_ns() -> u64 {
    let ns = COARSE_REALTIME_NS.load(Ordering::Acquire);
    if ns == 0 { realtime_ns() } else { ns }
}

/// Refresh the coarse realtime snapshot after tick-time clock adjustment.
/// Returns the value so the vvar publisher uses the identical snapshot.
/// # C: O(1)
/// # Ctx: any, including the timer IRQ
pub fn refresh_coarse_realtime() -> u64 {
    let ns = realtime_ns();
    COARSE_REALTIME_NS.store(ns, Ordering::Release);
    ns
}

/// Current CLOCK_BOOTTIME including recorded suspend duration. # C: O(1)
pub fn boottime_ns() -> u64 {
    let c = CLOCK.read();
    c.boottime(source_ns().saturating_sub(c.suspend_ns))
}

/// Current CLOCK_TAI using the independently owned TAI-UTC offset. # C: O(1)
pub fn tai_ns() -> u64 {
    let c = CLOCK.read();
    c.tai(source_ns().saturating_sub(c.suspend_ns))
}

/// Step CLOCK_REALTIME and return its exact old-domain monotonic boundary.
/// # C: O(1)
pub fn set_realtime(target_ns: u64) -> u64 {
    // Sampled before the write so the monotonic read is not taken with IRQs
    // masked and the writer section stays as short as Linux keeps it.
    let mono = crate::monotonic_ns();
    CLOCK.write::<Irq>(|c| c.set_realtime(mono, target_ns));
    COARSE_REALTIME_NS.store(target_ns, Ordering::Release);
    mono
}

/// Seed CLOCK_REALTIME from a persistent clock. # C: O(1)
pub fn seed_realtime(target_ns: u64) { let _ = set_realtime(target_ns); }

/// `ADJ_SETOFFSET`: shift CLOCK_REALTIME by a signed delta. A step, so
/// callers must follow with the absolute-deadline reprojection. # C: O(1)
pub fn inject_offset(delta_ns: i128) -> Result<u64, TimeError> {
    let mono = crate::monotonic_ns();
    CLOCK.write_with::<Irq, _>(|c| c.inject_offset(mono, delta_ns))?;
    COARSE_REALTIME_NS.store(realtime_ns(), Ordering::Release);
    Ok(mono)
}

/// Apply one NTP discipline increment to CLOCK_REALTIME. Continuous, not a
/// step: the realtime generation is unchanged. # C: O(1)
/// # Ctx: any, including the timer IRQ
pub fn slew_realtime(delta_ns: i64) { CLOCK.write::<Irq>(|c| c.slew(delta_ns)); }

/// Set the kernel TAI-UTC offset in seconds. # C: O(1)
pub fn set_tai_offset(seconds: i32) -> Result<(), TimeError> {
    CLOCK.write_with::<Irq, _>(|c| c.set_tai_offset(seconds))
}

/// Inject one completed sleep interval (`32a§7`).
///
/// CLOCK_BOOTTIME and CLOCK_REALTIME advance by it; CLOCK_MONOTONIC does not.
/// # C: O(1)
/// # Ctx: IRQ-off, single-CPU
pub fn account_suspend(elapsed_ns: u64) {
    CLOCK.write::<Irq>(|c| c.account_suspend(elapsed_ns));
    COARSE_REALTIME_NS.store(realtime_ns(), Ordering::Release);
}

/// Current TAI-UTC offset in seconds. # C: O(1)
pub fn tai_offset() -> i32 { CLOCK.read().tai_offset_sec }

/// Clock-step generation for realtime absolute deadline consumers. # C: O(1)
pub fn realtime_generation() -> u64 { CLOCK.read().realtime_generation }

/// Signed realtime-minus-monotonic offset, clamped to the legacy u64 ABI. # C: O(1)
pub fn realtime_offset_ns() -> u64 {
    CLOCK.read().wall_offset_ns.clamp(0, u64::MAX as i128) as u64
}

/// Unix epoch seconds corresponding to monotonic zero. # C: O(1)
pub fn boot_unix_seconds() -> u64 { realtime_offset_ns() / 1_000_000_000 }
