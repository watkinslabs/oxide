//! Period-elapsed notification from a card driver, and the PCM poll
//! readiness it wakes. The driver services its own stream or queue interrupt
//! and calls `period_elapsed` from process context; the core re-reads the
//! ring position, advances `hw_ptr` (counting the lap a quiet ring hides)
//! and wakes the descriptor's pollers.

use crate::uapi::{STATE_DRAINING, STATE_PAUSED, STATE_PREPARED, STATE_RUNNING};

/// One period of `device`'s playback (or capture) ring completed.
/// # C: O(1) plus poll-subscriber wakeups
/// # Ctx: process; no sound or driver lock held
pub fn period_elapsed(owner: crate::SoundOwnerKey, device: crate::ops::PcmDevice, capture: bool) {
    let _ = if capture { crate::capture::update_hw_ptr(owner, device, true) }
            else { crate::pcm::update_hw_ptr(owner, device, true) };
    crate::device::wake_pcm(owner, device, capture);
}

/// Poll mask for a PCM descriptor in `state` with `avail` frames ready: `ok`
/// once `avail_min` are, nothing while waiting, `ok` plus an error in any
/// state that cannot transfer. A draining capture stays readable, erroring
/// once empty; a draining playback waits. # C: O(1)
pub(crate) fn ready_mask(state: u32, avail: u64, avail_min: u64, capture: bool, ok: u32) -> u32 {
    match state {
        STATE_RUNNING | STATE_PREPARED | STATE_PAUSED => if avail >= avail_min { ok } else { 0 },
        STATE_DRAINING if capture => if avail == 0 { ok | vfs::POLL_ERR } else { ok },
        STATE_DRAINING => 0,
        _ => ok | vfs::POLL_ERR,
    }
}

#[cfg(test)]
#[path = "tests/pcm_elapsed.rs"]
mod tests;
