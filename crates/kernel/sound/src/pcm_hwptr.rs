//! Hardware-pointer advance from a driver's in-ring position: the core owns
//! the lap count (`base`), the driver reports only where in the ring the
//! hardware is. A period-elapsed update additionally knows one period has
//! passed since the last one, so a position that seems not to have moved a
//! full period after more than half a buffer of wall time is a whole lap,
//! not a stall. Positions and pointers are frames, pointers modulo `BOUNDARY`.

use crate::runtime::BOUNDARY;

const NS_PER_SEC: u64 = 1_000_000_000;

/// Ring geometry a running substream was configured with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Geometry { pub buffer: u64, pub period: u64, pub rate: u32 }

impl Geometry {
    fn usable(&self) -> bool { self.buffer != 0 && self.period != 0 && self.rate != 0 }
    fn buffer_ns(&self) -> u64 { self.buffer.saturating_mul(NS_PER_SEC) / u64::from(self.rate) }
}

/// An implausible pointer update `xrun_debug` reports: a jump of a buffer
/// plus a period or more (ignored), or more than a period and a half since
/// the previous update (applied; period wakeups or readers were late).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PtrError {
    Unexpected { pos: u64, new: u64, old: u64 },
    Lost { delta: u64, new: u64, old: u64 },
    /// The elapsed-time check found the position ahead of the wall clock and
    /// moved `hw_ptr` by the whole periods the clock allows instead.
    Skipping { pos: u64, delta: u64, period: u64, jdelta_ms: u64, delta_ms: u64, periods: u64, old: u64, new: u64 },
}

/// Slack the elapsed-time check allows the position over the wall clock.
const JCHECK_SLACK_NS: u64 = NS_PER_SEC / 100;
const NS_PER_MS: u64 = 1_000_000;

/// Lap and period bookkeeping behind one substream's `hw_ptr`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Tracker {
    /// `hw_ptr` of the ring's first frame in the current lap.
    base: u64,
    /// `hw_ptr` at the last whole period a period-elapsed update accounted.
    interrupt: u64,
    /// Monotonic time of the last update that read the position.
    stamp_ns: u64,
    /// Diagnostic the last `advance` raised, until taken.
    error: Option<PtrError>,
    /// `xrun_debug` asked for the elapsed-time check (never for a card that
    /// reports its position only per completed block).
    jcheck: bool,
}

impl Tracker {
    /// PREPARE/RESET: the ring restarts at the current `hw_ptr`. # C: O(1)
    pub(crate) fn reset(&mut self, hw_ptr: u64, period: u64) {
        self.base = 0;
        self.interrupt = if period == 0 { hw_ptr } else { hw_ptr - hw_ptr % period };
    }

    /// START or PAUSE release: elapsed time restarts here. # C: O(1)
    pub(crate) fn start(&mut self, now_ns: u64) { self.stamp_ns = now_ns; }

    /// Enable or disable the elapsed-time position check. # C: O(1)
    pub(crate) fn set_jiffies_check(&mut self, on: bool) { self.jcheck = on; }

    /// The diagnostic the last update raised, if any. # C: O(1)
    pub(crate) fn take_error(&mut self) -> Option<PtrError> { self.error.take() }

    /// The new `hw_ptr` for in-ring position `pos`, or `None` when it does not
    /// move (or the position is implausible and is ignored). `elapsed` says
    /// the caller is a period-elapsed update. # C: O(1)
    pub(crate) fn advance(&mut self, old: u64, pos: u64, g: Geometry, elapsed: bool, now_ns: u64) -> Option<u64> {
        if !g.usable() { return None; }
        self.error = None;
        let pos = if pos >= g.buffer { 0 } else { pos };
        let mut base = self.base;
        let mut new = base + pos;
        let mut lapped = false;
        if elapsed && self.interrupt + g.period > new
            && now_ns.saturating_sub(self.stamp_ns) > g.buffer_ns() / 2 {
            base = next_lap(base, g.buffer);
            new = base + pos;
            lapped = true;
        }
        if !lapped && new < old {
            base = next_lap(base, g.buffer);
            new = base + pos;
        }
        let mut delta = (new + BOUNDARY - old) % BOUNDARY;
        if delta >= g.buffer + g.period {
            self.error = Some(PtrError::Unexpected { pos, new, old });
            return None;
        }
        let jdelta = now_ns.saturating_sub(self.stamp_ns);
        if self.jcheck && delta.saturating_mul(NS_PER_SEC) / u64::from(g.rate) > jdelta + JCHECK_SLACK_NS {
            let periods = jdelta / (g.period * NS_PER_SEC / u64::from(g.rate) + JCHECK_SLACK_NS);
            let moved = (old + periods * g.period) % BOUNDARY;
            self.error = Some(PtrError::Skipping { pos, delta, period: g.period, jdelta_ms: jdelta / NS_PER_MS,
                delta_ms: delta * 1000 / u64::from(g.rate), periods, old, new: moved });
            new = moved;
            base = new - new % g.buffer;
            delta = 0;
        }
        if delta > g.period + g.period / 2 { self.error = Some(PtrError::Lost { delta, new, old }); }
        self.stamp_ns = now_ns;
        if new == old { return None; }
        if elapsed {
            let since = (new + BOUNDARY - self.interrupt) % BOUNDARY;
            self.interrupt = (self.interrupt + since - since % g.period) % BOUNDARY;
        }
        self.base = base;
        Some(new)
    }
}

fn next_lap(base: u64, buffer: u64) -> u64 {
    let next = base + buffer;
    if next >= BOUNDARY { 0 } else { next }
}

#[cfg(test)]
#[path = "tests/pcm_hwptr.rs"]
mod tests;
