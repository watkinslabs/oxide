//! Hosted stand-ins for the vblank kernel mechanics: the clock is the hosted
//! deadline clock, and a blocking wait advances that clock to the instant the
//! wait would end. Tests drive delivery with `scanout::deliver_due`.

use syscall::errno::Errno;

use super::clock::passed;
use super::limits::{FLIP_DONE_TIMEOUT_NS, WAIT_VBLANK_TIMEOUT_NS};
use super::state;

/// # C: O(1)
pub fn now() -> u64 { sched::deadline::clock::now_ns() }
/// # C: O(1)
pub fn user_ns(t: u64) -> u64 { t }
/// # C: O(1)
pub fn kick() {}
/// # C: O(1)
pub fn wake_waiters() {}

/// Advance the clock to `target`'s vblank (or the timeout). # C: O(1)
pub fn wait_vblank(card: u32, pipe: u32, req: u64) -> Result<(), Errno> {
    let n = now();
    let (seq, _, on) = state::count_and_time(card, pipe, n);
    if !on || passed(seq, req) { return Ok(()); }
    match state::arrival_of(card, pipe, req, n) {
        Some(at) if at < n + WAIT_VBLANK_TIMEOUT_NS => { sched::deadline::clock::set_now_ns(at); Ok(()) }
        _ => { sched::deadline::clock::set_now_ns(n + WAIT_VBLANK_TIMEOUT_NS); Err(Errno::Ebusy) }
    }
}

/// Advance the clock to the last commit's vblank. # C: O(1)
pub fn wait_flip_done(card: u32, pipe: u32) {
    let target = state::flip_target(card, pipe);
    let n = now();
    if let Some(at) = state::arrival_of(card, pipe, target, n) { sched::deadline::clock::set_now_ns(at.min(n + FLIP_DONE_TIMEOUT_NS)); }
}
