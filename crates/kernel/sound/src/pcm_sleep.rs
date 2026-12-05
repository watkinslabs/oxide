//! Per-substream sleep for blocking transfers and drain. A wakeup bumps a
//! generation the sleeper compares against, so every wakeup (a period, a
//! stop, an XRUN) returns the sleeper to the caller's decision ladder, and
//! the wait bound restarts from each one. The scheduler sleep is
//! kernel-only; hosted tests substitute a hook that plays the driver.

#[cfg(target_os = "oxide-kernel")]
#[path = "pcm_sleep_kernel.rs"] mod imp;
#[cfg(not(target_os = "oxide-kernel"))]
#[path = "pcm_sleep_hosted.rs"] mod imp;

pub(crate) use imp::Sleep;
#[cfg(test)] pub(crate) use imp::set_hook;

/// How one sleep ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Slept {
    /// A wakeup arrived after the generation the caller saw.
    Woken,
    /// The bound passed with no wakeup.
    TimedOut,
    /// A signal is pending: the syscall restarts or reports EINTR.
    Interrupted,
}
