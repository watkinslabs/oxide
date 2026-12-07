//! Grace-period stall probe: which online CPUs still owe the in-flight
//! period a quiescent state. Read side of the RCU CPU stall warning; the
//! scheduler owns timing and the per-CPU report.

use super::*;

/// One in-flight grace period as seen by a stall check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpProbe {
    /// Completed-period sequence while this period is open.
    pub seq: u64,
    /// Online CPUs whose `CPU_QS` has not advanced past the period snapshot.
    pub blocking: [u64; CPU_MASK_WORDS],
}

impl GpProbe {
    /// True iff `cpu` still owes this period a QS. # C: O(1)
    pub fn blocks(&self, cpu: usize) -> bool {
        cpu < MAX_CPUS && self.blocking[cpu / u64::BITS as usize] >> (cpu % u64::BITS as usize) & 1 != 0
    }
}

/// Grace-period machine as one stall check sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpState {
    /// Drain state held elsewhere; sample again next tick.
    Busy,
    /// No period open.
    Idle,
    /// A period is in flight.
    Open(GpProbe),
}

/// Snapshot the in-flight grace period without blocking.
/// # C: O(MAX_CPUS)
/// # Ctx: any; never blocks
pub fn gp_probe() -> GpState {
    let Some(st) = STATE.try_lock() else { return GpState::Busy };
    if !st.active { return GpState::Idle; }
    let mask = online();
    let mut blocking = [0u64; CPU_MASK_WORDS];
    for (w, mut bits) in mask.into_iter().enumerate() {
        while bits != 0 {
            let b = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let c = w * u64::BITS as usize + b;
            if c < MAX_CPUS && CPU_QS[c].0.load(Ordering::Acquire) <= st.snap[c] {
                blocking[w] |= 1 << b;
            }
        }
    }
    GpState::Open(GpProbe { seq: GP_SEQ.load(Ordering::Acquire), blocking })
}

/// This CPU's quiescent-state count (stall reports print it). # C: O(1)
pub fn cpu_qs(cpu: usize) -> u64 {
    if cpu < MAX_CPUS { CPU_QS[cpu].0.load(Ordering::Acquire) } else { 0 }
}

/// Callback invocation in progress: `Some(invocation sequence)` while a
/// drainer is running callbacks, `None` otherwise. A sequence that stays the
/// same across samples is one invocation still running (a sleeping callback).
/// # C: O(1)
/// # Ctx: any; never blocks
pub fn invoke_probe() -> Option<u64> {
    DRAIN_ACTIVE.load(Ordering::Acquire).then(|| INVOKE_SEQ.load(Ordering::Acquire))
}
