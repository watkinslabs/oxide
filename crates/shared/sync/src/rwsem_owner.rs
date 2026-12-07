//! Sleeping-rwsem owner word (Linux `sem->owner`): the task that last took the
//! lock, flagged when it took it shared. A writer sets it on acquire and
//! clears it on release; a reader sets it on acquire and leaves it, so a
//! reader-owned lock names its LAST reader, a hint not a proof, as the
//! reference's `rwsem_owner` is. A waiter hands this word to its park hook,
//! which is how the hung-task report names who it is blocked on.

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

/// Set in an owner word taken shared (Linux `RWSEM_READER_OWNED`).
pub const READER_OWNED: u32 = 1 << 31;
const ID_MASK: u32 = !READER_OWNED;

/// Running task id source; 0 (no owner) until the scheduler installs it.
static CURRENT_ID: AtomicUsize = AtomicUsize::new(0);

/// Install the running-task id source the owner words record. # C: O(1)
pub fn set_current_id_hook(current: fn() -> u32) {
    CURRENT_ID.store(current as usize, Ordering::Release);
}

/// Clear the id source (hosted tests). # C: O(1)
pub fn clear_current_id_hook() { CURRENT_ID.store(0, Ordering::Release); }

fn current_id() -> u32 {
    let raw = CURRENT_ID.load(Ordering::Acquire);
    if raw == 0 { return 0; }
    // SAFETY: only `set_current_id_hook` stores here, always a `fn() -> u32`.
    let current: fn() -> u32 = unsafe { core::mem::transmute::<usize, fn() -> u32>(raw) };
    current() & ID_MASK
}

/// Decoded owner word: `(task id, taken shared)`; `None` when no owner is recorded.
/// # C: O(1)
pub const fn decode(word: u32) -> Option<(u32, bool)> {
    let id = word & ID_MASK;
    if id == 0 { None } else { Some((id, word & READER_OWNED != 0)) }
}

/// One rwsem's owner word.
pub struct RwsemOwner(AtomicU32);

impl RwsemOwner {
    /// No owner. # C: O(1)
    pub const fn new() -> Self { Self(AtomicU32::new(0)) }
    /// Record the running task as the exclusive owner. # C: O(1)
    pub fn set_writer(&self) { self.0.store(current_id(), Ordering::Relaxed); }
    /// Record the running task as the last shared owner. # C: O(1)
    pub fn set_reader(&self) {
        let id = current_id();
        self.0.store(if id == 0 { 0 } else { id | READER_OWNED }, Ordering::Relaxed);
    }
    /// Writer release: no owner. # C: O(1)
    pub fn clear(&self) { self.0.store(0, Ordering::Relaxed); }
    /// Raw word for a park hook or report. # C: O(1)
    pub fn word(&self) -> u32 { self.0.load(Ordering::Relaxed) }
}

impl Default for RwsemOwner { fn default() -> Self { Self::new() } }

#[cfg(test)]
#[path = "rwsem_owner/tests.rs"]
mod tests;
