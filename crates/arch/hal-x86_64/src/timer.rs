use hal::{Nanos, TimerOps};

// ---------------------------------------------------------------------------
// TimerOps (`20§12`)
// ---------------------------------------------------------------------------

pub struct X86TimerOps;

impl TimerOps for X86TimerOps {
    /// Current clocksource (`20§12`). # C: O(1)
    fn monotonic_ns() -> Nanos { Nanos(crate::clocksource::monotonic_ns()) }

    /// # C: O(1)
    fn freq_khz() -> u32 { crate::clocksource::tsc_khz() }
}
