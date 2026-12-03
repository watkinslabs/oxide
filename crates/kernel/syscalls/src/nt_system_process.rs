//! Object-server shutdown policy (`31fl§6`): how long the server outlives its
//! last user process before signalling the system processes' shutdown event.
//! Ungated so the value is answerable by a hosted test; the state lives with
//! `sched::nt_object::Shutdown`, the timing in `kernel`.
//!   kernel — arming on a user process's end or a marking, and the due check.

/// Grace between the last user process ending and the shutdown event; a user
/// process running when it ends cancels the shutdown.
pub(crate) const SHUTDOWN_GRACE_NS: u64 = 3_000_000_000;

#[cfg(target_os = "oxide-kernel")]
#[path = "nt_system_process/kernel.rs"]
pub(crate) mod kernel;

#[cfg(test)]
#[path = "tests/nt_system_process.rs"]
mod tests;
