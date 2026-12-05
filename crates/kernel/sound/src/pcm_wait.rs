//! Substream state decisions shared by the transfer, drain and pointer paths:
//! which states may move data, when a pointer update ends a stream (XRUN or
//! drain done), how a sleeping transfer reacts to each wakeup, and how long
//! it waits for one. Pure functions over the runtime words, so every
//! ordering here is checked without a scheduler.

use syscall::errno::Errno;

use crate::uapi::*;

const NS_PER_MS: u64 = 1_000_000;
/// Shortest period-wakeup wait before a transfer reports DMA/IRQ trouble.
const MIN_WAIT_MS: u64 = 100;
/// Wait bound in ms per frame-second: one buffer's duration plus a tenth.
const WAIT_MS_PER_RATE: u64 = 1100;

/// A transfer may touch the ring in this state; XRUN is EPIPE, SUSPENDED
/// ESTRPIPE, every other state EBADFD. # C: O(1)
pub(crate) fn accessible(state: u32) -> Result<(), Errno> {
    match state {
        STATE_PREPARED | STATE_RUNNING | STATE_PAUSED => Ok(()),
        STATE_XRUN => Err(Errno::Epipe),
        STATE_SUSPENDED => Err(Errno::Estrpipe),
        _ => Err(Errno::Ebadfd),
    }
}

/// The state a pointer update leaves a running or draining stream in, when it
/// changes: a playback drain completes once the whole buffer is free, any
/// other running stream overruns once `avail` reaches `stop_threshold`.
/// # C: O(1)
pub(crate) fn update_state(state: u32, avail: u64, buffer: u64, stop_threshold: u64) -> Option<u32> {
    match state {
        STATE_DRAINING => (avail >= buffer).then_some(STATE_SETUP),
        STATE_RUNNING => (avail >= stop_threshold).then_some(STATE_XRUN),
        _ => None,
    }
}

/// Frames a sleeping transfer needs before it resumes: at most `avail_min`
/// (at least one), never more than it still has to move. # C: O(1)
pub(crate) fn twake(remaining: u64, avail_min: u64) -> u64 { remaining.min(avail_min.max(1)) }

/// How long one sleep waits for a period wakeup before the transfer gives
/// up: a buffer's duration plus ten percent, at least 100 ms. # C: O(1)
pub(crate) fn wait_ns(buffer: u64, rate: u32) -> u64 {
    let ms = if rate == 0 { 0 } else { buffer.saturating_mul(WAIT_MS_PER_RATE) / u64::from(rate) };
    ms.max(MIN_WAIT_MS).saturating_mul(NS_PER_MS)
}

/// What a sleeping transfer does after a wakeup or a timed-out sleep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wake {
    /// Enough frames: transfer `avail` (0 marks a drained capture).
    Ready(u64),
    /// Sleep again.
    Sleep,
    /// End the transfer with this error.
    Fail(Errno),
}

/// The decision after one sleep: a state that ended the stream fails it
/// (XRUN EPIPE, a draining playback EPIPE, a draining capture reads what
/// is left, unconfigured EBADFD, SUSPENDED ESTRPIPE), a pause keeps
/// waiting without a deadline, enough frames resume, and a sleep that
/// timed out without either is DMA/IRQ trouble (EIO). # C: O(1)
pub(crate) fn after_wake(state: u32, avail: u64, twake: u64, capture: bool, timed_out: bool) -> Wake {
    match state {
        STATE_SUSPENDED => return Wake::Fail(Errno::Estrpipe),
        STATE_XRUN => return Wake::Fail(Errno::Epipe),
        STATE_DRAINING if capture => return Wake::Ready(0),
        STATE_DRAINING => return Wake::Fail(Errno::Epipe),
        STATE_OPEN | STATE_SETUP => return Wake::Fail(Errno::Ebadfd),
        STATE_PAUSED => return if avail >= twake { Wake::Ready(avail) } else { Wake::Sleep },
        _ => {}
    }
    if avail >= twake { Wake::Ready(avail) }
    else if timed_out { Wake::Fail(Errno::Eio) }
    else { Wake::Sleep }
}

/// HWSYNC (and SYNC_PTR's hwsync flag, DELAY): whether the pointer is
/// re-read, or the error the state reports. A draining capture is EBADFD.
/// # C: O(1)
pub(crate) fn hwsync(state: u32, capture: bool) -> Result<bool, Errno> {
    match state {
        STATE_DRAINING if capture => Err(Errno::Ebadfd),
        STATE_DRAINING | STATE_RUNNING => Ok(true),
        STATE_PREPARED | STATE_PAUSED => Ok(false),
        STATE_SUSPENDED => Err(Errno::Estrpipe),
        STATE_XRUN => Err(Errno::Epipe),
        _ => Err(Errno::Ebadfd),
    }
}

/// How DRAIN begins on a playback substream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DrainInit {
    /// Prepared with queued frames: start the hardware straight into DRAINING.
    StartDraining,
    /// Running: keep the hardware going, now DRAINING.
    Draining,
    /// Nothing to play (empty prepared ring, or an XRUN): straight to SETUP.
    Setup,
    /// Already drained or never started: nothing changes.
    Keep,
    /// Unconfigured or suspended: EBADFD.
    Fail(Errno),
}

/// DRAIN's entry decision for a playback substream in `state` holding
/// `queued` frames (a pause has already been released). # C: O(1)
pub(crate) fn drain_init(state: u32, queued: u64) -> DrainInit {
    match state {
        STATE_OPEN | STATE_SUSPENDED => DrainInit::Fail(Errno::Ebadfd),
        STATE_PREPARED if queued != 0 => DrainInit::StartDraining,
        STATE_PREPARED | STATE_XRUN => DrainInit::Setup,
        STATE_RUNNING => DrainInit::Draining,
        _ => DrainInit::Keep,
    }
}

/// XRUN ioctl: a running stream is stopped in XRUN, an XRUN stays, every
/// other state is EBADFD. Some(true) means "stop the hardware now". # C: O(1)
pub(crate) fn xrun(state: u32) -> Result<bool, Errno> {
    match state {
        STATE_XRUN => Ok(false),
        STATE_RUNNING => Ok(true),
        _ => Err(Errno::Ebadfd),
    }
}

/// PREPARE admission: unconfigured is EBADFD, a running stream (or a
/// draining playback) is EBUSY. # C: O(1)
pub(crate) fn prepare(state: u32, capture: bool) -> Result<(), Errno> {
    match state {
        STATE_OPEN => Err(Errno::Ebadfd),
        STATE_RUNNING => Err(Errno::Ebusy),
        STATE_DRAINING if !capture => Err(Errno::Ebusy),
        _ => Ok(()),
    }
}

#[cfg(test)]
#[path = "tests/pcm_wait.rs"]
mod tests;
