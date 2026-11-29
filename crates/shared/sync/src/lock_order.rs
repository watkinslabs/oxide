//! Lock dependencies for spinning locks and sleepable semaphores. The kernel
//! installs the task/context provider, so an acquisition survives a schedule.
use crate::LockClass;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode { Write, Read, RecursiveRead }

#[cfg(feature = "debug-lockdep")]
mod graph;
#[cfg(feature = "debug-lockdep")]
pub(crate) mod key;
#[cfg(feature = "debug-lockdep")]
pub use graph::{set_hook, Event, TaskLocks, cycle_count, incomplete_count};

/// Record a potentially blocking acquisition before entering its wait loop.
/// Successful trylocks join the held stack without an incoming dependency.
/// # C: O(1) disabled, O(held depth × graph size) on new diagnostic edges
#[inline(always)]
#[cfg_attr(feature = "debug-lockdep", track_caller)]
pub fn acquire<C: LockClass, T>(lock: &T, mode: Mode, trylock: bool) {
    #[cfg(feature = "debug-lockdep")]
    graph::event(Event::Acquire { class: C::rank(), name: C::name(), site: core::panic::Location::caller(), addr: lock as *const T as usize, mode, trylock });
    #[cfg(not(feature = "debug-lockdep"))]
    let _ = (lock, mode, trylock);
}

#[cfg(feature = "debug-lockdep")]
#[track_caller]
pub(crate) fn acquire_key<C: LockClass, T>(lock: &T, class: u16, mode: Mode, trylock: bool) {
    graph::event(Event::Acquire { class, name: C::name(), site: core::panic::Location::caller(),
        addr: lock as *const T as usize, mode, trylock });
}

/// Remove this acquisition, including cancellation of an interruptible wait.
/// # C: O(1) disabled, O(held depth) with diagnostics
#[inline(always)]
pub fn release<C: LockClass, T>(lock: &T) {
    #[cfg(feature = "debug-lockdep")]
    graph::event(Event::Release { class: C::rank(), addr: lock as *const T as usize });
    #[cfg(not(feature = "debug-lockdep"))]
    let _ = lock;
}
