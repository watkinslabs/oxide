//! Grace-period stall warning. A period open for [`STALL_FIRST_NS`] names
//! every CPU that still owes it a quiescent state, with what that CPU is
//! running; repeats every [`STALL_REPEAT_NS`] while the same period stays
//! open. Always on: one try-locked probe per RCU drain tick.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// First warning after a period has been open this long.
pub const STALL_FIRST_NS: u64 = 21_000_000_000;
/// Repeat interval while the same period remains open.
pub const STALL_REPEAT_NS: u64 = 3 * STALL_FIRST_NS;

/// Open-period clock. `seq` is the completed-period sequence the open period
/// was first seen under; `u64::MAX` = none open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StallClock { pub seq: u64, pub since: u64, pub next: u64 }

impl StallClock {
    /// No period open. # C: O(1)
    pub const fn new() -> Self { Self { seq: u64::MAX, since: 0, next: 0 } }

    /// Advance with one probe. Returns the open period's age when a warning
    /// is due. `open` = the in-flight period's sequence, `None` = no period.
    /// # C: O(1)
    pub fn step(&mut self, open: Option<u64>, now: u64) -> Option<u64> {
        let Some(seq) = open else { *self = Self::new(); return None };
        if seq != self.seq {
            *self = Self { seq, since: now, next: now.saturating_add(STALL_FIRST_NS) };
            return None;
        }
        if now < self.next { return None; }
        self.next = now.saturating_add(STALL_REPEAT_NS);
        Some(now - self.since)
    }
}

/// One [`StallClock`] in atomics; `CHECKING` admits one checker at a time.
struct ClockCell { seq: AtomicU64, since: AtomicU64, next: AtomicU64 }

impl ClockCell {
    const fn new() -> Self { Self { seq: AtomicU64::new(u64::MAX), since: AtomicU64::new(0), next: AtomicU64::new(0) } }
    fn step(&self, open: Option<u64>, now: u64) -> Option<u64> {
        let mut c = StallClock { seq: self.seq.load(Ordering::Relaxed), since: self.since.load(Ordering::Relaxed),
                                 next: self.next.load(Ordering::Relaxed) };
        let due = c.step(open, now);
        self.seq.store(c.seq, Ordering::Relaxed);
        self.since.store(c.since, Ordering::Relaxed);
        self.next.store(c.next, Ordering::Relaxed);
        due
    }
}

/// Open grace period clock.
static GP: ClockCell = ClockCell::new();
/// Running callback invocation clock: one invocation that never returns
/// (a sleeping callback) delays every queued callback and `rcu_barrier`.
static INVOKE: ClockCell = ClockCell::new();
static CHECKING: AtomicBool = AtomicBool::new(false);

/// Drain-tick hook. A busy drain state skips this sample; the period's
/// first-seen time is kept, so a skipped sample never resets the clock.
/// # C: O(MAX_CPUS) when a probe succeeds
/// # Ctx: timer callback; never blocks
pub fn check(now: u64) {
    let probe = match sync::gp_probe() {
        sync::GpState::Busy => return,
        sync::GpState::Idle => None,
        sync::GpState::Open(p) => Some(p),
    };
    if CHECKING.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() { return; }
    let due = GP.step(probe.map(|p| p.seq), now);
    let invoke_due = INVOKE.step(sync::invoke_probe(), now);
    CHECKING.store(false, Ordering::Release);
    if let (Some(age), Some(p)) = (due, probe) { report(&p, age); }
    if let Some(age) = invoke_due { report_invoke(age); }
}

#[cfg(target_os = "oxide-kernel")]
fn report_invoke(age: u64) {
    klog::write_raw(b"rcu: INFO: callback invocation stalled: age_ms=");
    klog::write_dec_u64(age / 1_000_000);
    klog::write_raw(b" pending=");
    klog::write_dec_u64(sync::pending_callbacks() as u64);
    klog::write_raw(b"\n");
}

#[cfg(not(target_os = "oxide-kernel"))]
fn report_invoke(_age: u64) {}

#[cfg(target_os = "oxide-kernel")]
fn report(p: &sync::GpProbe, age: u64) {
    klog::write_raw(b"rcu: INFO: grace period stalled: gp_seq=");
    klog::write_dec_u64(p.seq);
    klog::write_raw(b" age_ms=");
    klog::write_dec_u64(age / 1_000_000);
    klog::write_raw(b"\n");
    for cpu in 0..cpu::MAX_CPUS {
        if !p.blocks(cpu) { continue; }
        klog::write_raw(b"rcu:   cpu=");
        klog::write_dec_u64(cpu as u64);
        klog::write_raw(b" qs=");
        klog::write_dec_u64(sync::cpu_qs(cpu));
        // SAFETY: `global_for` is sound for any index and yields `None` before
        // that CPU installs its runqueue; the runqueue owns the current Arc.
        if let Some(rq) = unsafe { crate::live::runqueue::global_for(cpu as u32) } {
            // SAFETY: lock-free reads of refcount-stable fields of the task the
            // runqueue currently owns, as the hard-lockup report does.
            let t = unsafe { rq.current_ref() };
            klog::write_raw(b" tid=");
            klog::write_dec_u64(t.tid as u64);
            klog::write_raw(b" last-syscall=");
            crate::diag::format::emit_syscall(t.last_syscall_nr.load(Ordering::Relaxed));
            klog::write_raw(b" nr_running=");
            klog::write_dec_u64(rq.nr_running.load(Ordering::Relaxed) as u64);
            klog::write_raw(b" switches=");
            klog::write_dec_u64(rq.nr_switches.load(Ordering::Relaxed));
        }
        klog::write_raw(b" preempt_count=0x");
        klog::write_hex_u64(crate::preempt::preempt_count_on(cpu) as u64);
        let tick = super::qs::last_tick(cpu);
        klog::write_raw(if tick & super::qs::TICK_FROM_USER != 0 { b" last-tick=user count=0x" }
                        else { b" last-tick=kernel count=0x" });
        klog::write_hex_u64((tick & !super::qs::TICK_FROM_USER) as u64);
        klog::write_raw(b"\n");
    }
}

#[cfg(not(target_os = "oxide-kernel"))]
fn report(_p: &sync::GpProbe, _age: u64) {}
