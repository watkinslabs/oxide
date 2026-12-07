//! Kernel mechanics for vblank delivery: the clock, the `drm_vblank` worker
//! that sends armed events when their vblank arrives, and blocking waits.
//!
//! The worker sleeps until the earliest armed vblank (a precise deadline
//! sleep) or until a new event is armed. Policy stays in `state`/`scanout`.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use sched::live::wait_list::WaitList;
use sched::{WaitOutcome, WaitState};
use syscall::errno::Errno;

use super::clock::passed;
use super::limits::{FLIP_DONE_TIMEOUT_NS, WAIT_VBLANK_TIMEOUT_NS};
use super::state;

/// Worker sleeps here; `kick` wakes it.
static WORKER_WQ: WaitList = WaitList::new();
/// Blocking `WAIT_VBLANK` / commit waiters; woken when a CRTC turns off.
static WAITERS: WaitList = WaitList::new();
static KICKS: AtomicU64 = AtomicU64::new(0);
static SPAWNED: AtomicBool = AtomicBool::new(false);

/// Monotonic clock the vblank counter and every deadline use. # C: O(1)
pub fn now() -> u64 { sched::deadline::clock::now_ns() }

/// `t` on CLOCK_MONOTONIC as userspace reads it (excludes suspended time). # C: O(1)
pub fn user_ns(t: u64) -> u64 { t.saturating_sub(now().saturating_sub(timekeeper::monotonic_ns())) }

/// Tell the worker a new event is armed, starting it on first use. # C: O(1)
pub fn kick() {
    if !SPAWNED.swap(true, Ordering::AcqRel) {
        let tid = sched::live::next_tid();
        // SAFETY: process context (an ioctl) with the runqueue installed;
        // `worker` is a 'static extern "C" fn that never returns; arg unused.
        if unsafe { sched::live::spawn_kernel_thread(tid, "drm_vblank", worker, 0) }.is_err() {
            SPAWNED.store(false, Ordering::Release);
        }
    }
    KICKS.fetch_add(1, Ordering::AcqRel);
    WORKER_WQ.wake_all();
}

/// Wake blocking waiters so they re-check a CRTC that turned off. # C: O(waiters)
pub fn wake_waiters() { WAITERS.wake_all(); }

extern "C" fn worker(_arg: usize) -> ! {
    loop {
        // Sample the kick count BEFORE scanning: an event armed after the scan
        // bumps it and the wait below returns at once.
        let gen = KICKS.load(Ordering::Acquire);
        let next = super::scanout::deliver_due(now());
        // SAFETY: running kthread holding no lock; WORKER_WQ is 'static and
        // its waker (`kick`) takes no lock this task holds.
        let _ = unsafe {
            sched::live::wait_event(&WORKER_WQ, sched::wait_policy::event_worker(), next.unwrap_or(0), now,
                || KICKS.load(Ordering::Acquire) != gen)
        };
    }
}

/// Sleep until `cond` holds, `limit` passes, or (interruptible) a signal;
/// each sleep ends at the pipe's next relevant vblank. # C: O(wakeups)
fn wait_for(card: u32, pipe: u32, target: u64, state_: WaitState, limit: u64) -> WaitOutcome {
    let done = || { let (seq, _, on) = state::count_and_time(card, pipe, now()); !on || passed(seq, target) };
    loop {
        if done() { return WaitOutcome::Ready; }
        let n = now();
        if n >= limit { return WaitOutcome::TimedOut; }
        let deadline = state::arrival_of(card, pipe, target, n).map_or(limit, |a| a.min(limit));
        // SAFETY: process context (an ioctl) holding no DRM lock; WAITERS is
        // 'static and its waker takes no lock this task holds.
        match unsafe { sched::live::wait_event(&WAITERS, state_, deadline, now, done) } {
            WaitOutcome::Interrupted => return WaitOutcome::Interrupted,
            _ => continue,
        }
    }
}

/// Blocking `WAIT_VBLANK`: `EINTR` on a signal, `EBUSY` after the timeout.
/// # C: O(wakeups)
pub fn wait_vblank(card: u32, pipe: u32, req: u64) -> Result<(), Errno> {
    match wait_for(card, pipe, req, WaitState::Interruptible, now() + WAIT_VBLANK_TIMEOUT_NS) {
        WaitOutcome::Ready => Ok(()),
        WaitOutcome::Interrupted => Err(Errno::Eintr),
        WaitOutcome::TimedOut => Err(Errno::Ebusy),
    }
}

/// Wait (uninterruptibly, bounded) until the pipe's last commit reached its
/// vblank. # C: O(wakeups)
pub fn wait_flip_done(card: u32, pipe: u32) {
    let target = state::flip_target(card, pipe);
    if target == 0 { return; }
    let _ = wait_for(card, pipe, target, WaitState::Uninterruptible, now() + FLIP_DONE_TIMEOUT_NS);
}
