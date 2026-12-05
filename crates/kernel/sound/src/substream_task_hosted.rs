//! Opener identity for hosted tests: a settable current process, numbered
//! the same in every namespace.

use core::sync::atomic::{AtomicU32, Ordering};

static CURRENT: AtomicU32 = AtomicU32::new(0);

/// # C: O(1)
pub(crate) fn current_tgid() -> u32 { CURRENT.load(Ordering::Acquire) }

/// # C: O(1)
pub(crate) fn pid_vnr(tgid: u32) -> i64 { i64::from(tgid) }

/// Make `tgid` the process the next open records. # C: O(1)
#[cfg(test)]
pub(crate) fn set_current(tgid: u32) { CURRENT.store(tgid, Ordering::Release); }
