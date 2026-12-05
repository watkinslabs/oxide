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

/// Lap and period bookkeeping behind one substream's `hw_ptr`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Tracker {
    /// `hw_ptr` of the ring's first frame in the current lap.
    base: u64,
    /// `hw_ptr` at the last whole period a period-elapsed update accounted.
    interrupt: u64,
    /// Monotonic time of the last update that read the position.
    stamp_ns: u64,
}

impl Tracker {
    /// PREPARE/RESET: the ring restarts at the current `hw_ptr`. # C: O(1)
    pub(crate) fn reset(&mut self, hw_ptr: u64, period: u64) {
        self.base = 0;
        self.interrupt = if period == 0 { hw_ptr } else { hw_ptr - hw_ptr % period };
    }

    /// START or PAUSE release: elapsed time restarts here. # C: O(1)
    pub(crate) fn start(&mut self, now_ns: u64) { self.stamp_ns = now_ns; }

    /// The new `hw_ptr` for in-ring position `pos`, or `None` when it does not
    /// move (or the position is implausible and is ignored). `elapsed` says
    /// the caller is a period-elapsed update. # C: O(1)
    pub(crate) fn advance(&mut self, old: u64, pos: u64, g: Geometry, elapsed: bool, now_ns: u64) -> Option<u64> {
        if !g.usable() { return None; }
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
        let delta = (new + BOUNDARY - old) % BOUNDARY;
        if delta >= g.buffer + g.period { return None; }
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
