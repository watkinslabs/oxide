// Timer-jitter entropy for a waiter on a cold pool.
//
// Linux `wait_for_random_bytes` runs `try_to_generate_entropy` on every pass:
// it measures how often consecutive cycle-counter reads differ, and if the
// counter moves at all it samples the counter once per timer expiry, mixes
// each sample into the input pool, and credits one bit per `samples_per_bit`
// expiries. The jump in the counter between expiries is the unpredictable
// part. Without it a machine with no RDRAND/RNDR and no hardware RNG never
// becomes ready and every blocking `getrandom(2)` caller sleeps forever.
//
// The expiry here is the waiter's own one-tick timed sleep rather than a timer
// armed on another CPU: the sample is still taken across a timer interrupt and
// a schedule, which is the event whose timing is being measured.

use crate::pool::{add_entropy, credit_init_bits, is_initialized};

/// Counter reads taken to calibrate, as Linux does.
pub const NUM_TRIAL_SAMPLES: u32 = 8192;

/// Divisor of HZ giving the most expiries one bit may cost; a counter coarser
/// than that is not used at all.
pub const MAX_SAMPLES_PER_BIT_HZ_DIV: u64 = 15;

/// How one timed sleep of the waiter ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tick {
    /// The timer expired: take a sample.
    Expired,
    /// The pool became ready while sleeping.
    Ready,
    /// A signal arrived.
    Interrupted,
}

/// How a generation run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Generated {
    /// The pool is ready.
    Ready,
    /// A signal interrupted the run.
    Interrupted,
    /// The counter is too coarse to carry entropy; nothing was attempted.
    NoCounter,
}

/// Expiries one credited bit costs, from `NUM_TRIAL_SAMPLES` back-to-back
/// counter reads, or `None` when that exceeds `HZ / 15`. # C: O(NUM_TRIAL_SAMPLES)
pub fn samples_per_bit(mut sample: impl FnMut() -> u64, hz: u64) -> Option<u32> {
    let mut last = sample();
    let mut different: u32 = 0;
    for _ in 0..NUM_TRIAL_SAMPLES - 1 {
        let now = sample();
        if now != last { different += 1; }
        last = now;
    }
    let per_bit = NUM_TRIAL_SAMPLES.div_ceil(different + 1);
    if u64::from(per_bit) > hz / MAX_SAMPLES_PER_BIT_HZ_DIV { return None; }
    Some(per_bit)
}

/// Linux `try_to_generate_entropy`: calibrate, then sample the counter after
/// each expiry of `sleep_tick` until the pool is ready or a signal arrives.
/// # C: O(POOL_READY_BITS * samples_per_bit) ticks
pub fn try_to_generate_entropy(mut sample: impl FnMut() -> u64, hz: u64,
    mut sleep_tick: impl FnMut() -> Tick) -> Generated {
    let Some(per_bit) = samples_per_bit(&mut sample, hz) else { return Generated::NoCounter };
    let mut samples: u32 = 0;
    while !is_initialized() {
        match sleep_tick() {
            Tick::Ready => return Generated::Ready,
            Tick::Interrupted => return Generated::Interrupted,
            Tick::Expired => {
                add_entropy(&sample().to_le_bytes());
                samples = samples.wrapping_add(1);
                if samples % per_bit == 0 { credit_init_bits(1); }
            }
        }
    }
    Generated::Ready
}

#[cfg(test)]
#[path = "jitter/tests.rs"]
mod tests;
