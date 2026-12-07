//! The sleeping rwsem a task is parked on (Linux `task->blocker` for the
//! rwsem types): the lock's key, whether the task waits as a writer, and the
//! lock's owner word when it parked. Set by the park hook, cleared when the
//! task is scheduled back in, read by the hung-task report so a blocked task
//! names who it is blocked on.

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

/// Low key bit marking a writer wait; rwsem keys are word-aligned addresses.
const AS_WRITER: usize = 1;

/// What a parked task is blocked on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockedOn {
    /// Lock address.
    pub key: usize,
    /// The task waits to take it exclusive.
    pub as_writer: bool,
    /// `(owner task id, owner took it shared)`, when an owner was recorded.
    pub owner: Option<(u32, bool)>,
}

/// One task's rwsem blocker record.
pub struct RwsemBlocker { lock: AtomicUsize, owner: AtomicU32 }

impl RwsemBlocker {
    /// Not blocked. # C: O(1)
    pub const fn new() -> Self { Self { lock: AtomicUsize::new(0), owner: AtomicU32::new(0) } }

    /// Record the rwsem this task is about to sleep on. # C: O(1)
    pub fn set(&self, key: usize, as_writer: bool, owner_word: u32) {
        self.owner.store(owner_word, Ordering::Relaxed);
        self.lock.store((key & !AS_WRITER) | if as_writer { AS_WRITER } else { 0 }, Ordering::Release);
    }

    /// The task runs again. # C: O(1)
    pub fn clear(&self) { self.lock.store(0, Ordering::Release); }

    /// Current record, read by another CPU. # C: O(1)
    pub fn get(&self) -> Option<BlockedOn> {
        let lock = self.lock.load(Ordering::Acquire);
        if lock == 0 { return None; }
        Some(BlockedOn { key: lock & !AS_WRITER, as_writer: lock & AS_WRITER != 0,
            owner: sync::rwsem_owner::decode(self.owner.load(Ordering::Relaxed)) })
    }
}

impl Default for RwsemBlocker { fn default() -> Self { Self::new() } }

#[cfg(test)]
#[path = "rwsem_blocker/tests.rs"]
mod tests;
