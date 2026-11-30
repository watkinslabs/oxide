//! Mount write references survive freeze but exclude a readonly attribute change.
//! A negative count is reserved for a short mount-topology transaction.

use super::{mnt_is_readonly, KResult, Mount, VfsError, MOUNT_WRITE};
use core::sync::atomic::Ordering;

const HELD: i32 = -1;

fn try_access(m: &Mount) -> KResult<()> {
    let mut count = m.mnt_writers.load(Ordering::Relaxed);
    loop {
        if count == HELD { return Err(VfsError::Ebusy); }
        match m.mnt_writers.compare_exchange_weak(count, count.checked_add(1).ok_or(VfsError::Eoverflow)?,
            Ordering::SeqCst, Ordering::Relaxed) {
            Ok(_) => break,
            Err(observed) => count = observed,
        }
    }
    // Paired with sb readonly-transition publication followed by its writer
    // scan. Either the scan sees our count, or we see the transition/RO flag.
    if m.sb().readonly_transition() || mnt_is_readonly(m) {
        mnt_put_write_access(m);
        return Err(VfsError::Erofs);
    }
    Ok(())
}

/// Hold one writer on this mount, independently of operation-level freeze
/// admission. Writable descriptions retain this through last close. # C: O(1) amortized
pub fn mnt_get_write_access(m: &Mount) -> KResult<()> {
    loop {
        match try_access(m) {
            Err(VfsError::Ebusy) => {
                // Only short MOUNT_WRITE critical sections can hold writers.
                drop(MOUNT_WRITE.lock());
            }
            result => return result,
        }
    }
}

/// Attempt optional admission without waiting for a remount. # C: O(1) amortized
pub(crate) fn mnt_try_get_write_access(m: &Mount) -> bool { try_access(m).is_ok() }

/// Release the writer reference acquired by mnt_get_write_access. # C: O(1)
pub fn mnt_put_write_access(m: &Mount) {
    let previous = m.mnt_writers.fetch_sub(1, Ordering::Release);
    debug_assert!(previous > 0);
}

pub(super) struct WriterHold<'a>(&'a Mount);

impl<'a> WriterHold<'a> {
    /// Caller owns MOUNT_WRITE until this guard is dropped.
    pub(super) fn new(m: &'a Mount) -> KResult<Self> {
        m.mnt_writers.compare_exchange(0, HELD, Ordering::AcqRel, Ordering::Relaxed)
            .map(|_| Self(m)).map_err(|_| VfsError::Ebusy)
    }
}

impl Drop for WriterHold<'_> {
    fn drop(&mut self) { self.0.mnt_writers.store(0, Ordering::Release); }
}
