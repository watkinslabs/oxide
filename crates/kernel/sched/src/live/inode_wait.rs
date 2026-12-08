use super::{schedule, KeyedWaitQueues};

/// `false` is the reader FIFO, `true` the writer FIFO.
static WAITERS: KeyedWaitQueues<(usize, bool)> = KeyedWaitQueues::new();

/// Register current while VFS holds the rwsem registration gate. # C: O(log N)
#[track_caller]
pub fn park(key: usize) {
    park_reader(key);
    crate::park_site::note(core::panic::Location::caller());
}

/// Register current for a signal/freezer-interruptible inode wait.
/// # C: O(log N)
#[track_caller]
pub fn park_interruptible(key: usize) {
    WAITERS.prepare_interruptible((key, false));
    crate::park_site::note(core::panic::Location::caller());
}

/// Register a rwsem reader while its registration gate is held. # C: O(log N)
#[track_caller]
pub fn park_reader(key: usize) {
    WAITERS.prepare((key, false));
    crate::park_site::note(core::panic::Location::caller());
}

/// Register a rwsem writer while its registration gate is held. # C: O(log N)
#[track_caller]
pub fn park_writer(key: usize) {
    WAITERS.prepare((key, true));
    crate::park_site::note(core::panic::Location::caller());
}

/// Register a rwsem waiter in its reader or writer FIFO, recording the lock
/// and the owner word that blocks it for the hung-task report
/// (`hung_task_set_blocker`). # C: O(log N)
#[track_caller]
pub fn park_rwsem(key: usize, writer: bool, owner: u32) {
    if let Some(cur) = super::schedule::current() { cur.rwsem_blocker.set(key, writer, owner); }
    if writer { park_writer(key); } else { park_reader(key); }
    crate::park_site::note(core::panic::Location::caller());
}

/// Schedule after VFS registered current and dropped the rwsem gate; the
/// task runs again, so its blocker record ends (`hung_task_clear_blocker`).
/// # C: sleeps
pub fn schedule_after_park() {
    // SAFETY: caller is parked on an inode wait list and holds no rwsem gate.
    unsafe { schedule(); }
    finish_rwsem_wait();
}

/// `finish_wait` for a rwsem waiter: drop current's own registration before it
/// retries. A wake from another source (signal, NT APC) leaves the entry
/// queued, and a later writer handoff (`wake_one`) would spend itself on this
/// task wherever it then sleeps, stranding the real waiter. A waiter the
/// rwsem woke was already popped, so this is then a no-op. # C: O(N_waiters)
pub fn finish_rwsem_wait() {
    let Some(cur) = super::schedule::current() else { return };
    if let Some(on) = cur.rwsem_blocker.get() { WAITERS.finish((on.key, on.as_writer)); }
    cur.rwsem_blocker.clear();
}

/// Running task id for rwsem owner words (`sync::rwsem_owner`); 0 before the
/// scheduler runs. # C: O(1)
pub fn current_owner_id() -> u32 { super::schedule::current().map(|t| t.tid).unwrap_or(0) }

/// Wake all tasks waiting for this inode state transition. # C: O(N_waiters)
pub fn wake(key: usize) {
    WAITERS.wake_all((key, false));
    WAITERS.wake_all((key, true));
}

/// Wake a rwsem's next writer, or its blocked reader batch when no writer
/// remains. The rwsem holds its registration gate across this choice.
/// # C: O(N_readers) in a reader phase, O(1) in a writer phase
pub fn wake_rwsem(key: usize, writers_waiting: bool) {
    if writers_waiting { WAITERS.wake_one((key, true)); }
    else { WAITERS.wake_all((key, false)); }
}

#[cfg(test)]
#[path = "inode_wait/tests.rs"]
mod tests;
