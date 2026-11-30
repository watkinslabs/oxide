// Landlock cross-thread enforcement (TSYNC).
//
// A TSYNC caller must not write sibling credentials in a registry walk.  That
// exposes a window in which siblings execute under different policies, misses
// clones published during the walk, and lets two concurrent walks interleave.
// Linux instead queues pseudo-signal task_work on every sibling.  Each target
// prepares on its own kernel stack, waits at a barrier, then commits only after
// every sibling (including clones discovered by repeated scans) is parked.

extern crate alloc;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};

use landlock::Domain;

use crate::Task;
#[cfg(any(target_os = "oxide-kernel", feature = "hosted"))]
use crate::TaskState;

const PREPARING: u8 = 0;
const COMMIT: u8 = 1;
const ABORT: u8 = 2;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Shared two-barrier state owned by one TSYNC syscall and its sibling work.
pub struct Transaction {
    id: u64,
    phase: AtomicU8,
    expected: AtomicU32,
    prepared: AtomicU32,
    finished: AtomicU32,
    domain: Option<Arc<Domain>>,
    set_no_new_privs: bool,
}

impl Transaction {
    fn new(domain: Option<Arc<Domain>>, set_no_new_privs: bool) -> Self {
        let mut id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        if id == 0 {
            id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        }
        Self {
            id,
            phase: AtomicU8::new(PREPARING),
            expected: AtomicU32::new(0),
            prepared: AtomicU32::new(0),
            finished: AtomicU32::new(0),
            domain,
            set_no_new_privs,
        }
    }

    fn all_prepared(&self) -> bool {
        self.prepared.load(Ordering::Acquire) == self.expected.load(Ordering::Acquire)
    }

    fn all_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire) == self.expected.load(Ordering::Acquire)
    }
}

/// Result of attempting to start a group transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartError {
    /// Another thread owns the process TSYNC writer exclusion.  Linux returns
    /// `restart_syscall()` so this thread runs the queued task work first.
    Restart,
    /// A target callback could not be reserved. No policy was committed.
    NoMemory,
}

/// Repeat discovery until a scan finds no task that has not already entered
/// the barrier. A child created during an earlier scan appears in the next
/// one; the wait between scans ensures its creator is parked before the final
/// empty scan can end discovery.
fn discover_until_stable(mut discover: impl FnMut() -> Result<bool, StartError>,
                         mut wait: impl FnMut()) -> Result<(), StartError> {
    loop {
        let found = discover()?;
        wait();
        if !found { return Ok(()); }
    }
}

/// The thread-group exec writer serializes all TSYNC enrollment scans. Account
/// the callback before making it runnable, then undo its debt on final close.
#[cfg(any(target_os = "oxide-kernel", feature = "hosted"))]
fn enqueue(txn: &Arc<Transaction>, task: &Arc<Task>) -> Result<bool, StartError> {
    if task.exiting.load(Ordering::Acquire) || task.state() == TaskState::Zombie
        || task.security.landlock_tsync_id.load(Ordering::Acquire) == txn.id
    {
        return Ok(false);
    }
    let token = crate::task_work::TaskWork::try_new().ok_or(StartError::NoMemory)?;
    txn.expected.fetch_add(1, Ordering::AcqRel);
    task.security.landlock_tsync_id.store(txn.id, Ordering::Release);
    if crate::task_work::add(task, token, Arc::clone(txn)).is_err() {
        txn.expected.fetch_sub(1, Ordering::AcqRel);
        return Ok(false);
    }
    Ok(true)
}

/// Run a Linux-shaped TSYNC transaction from `landlock_restrict_self`.
///
/// Every existing sibling enters its own return-to-user work and parks at the
/// preparation barrier.  The repeated scan captures a child published by a
/// sibling just before that sibling reaches the work; once all discovered
/// siblings are parked, none can still clone, so the final empty scan closes
/// the race.  Only then does the commit phase begin.
/// # C: O(rounds * N_tasks)
/// # Sleeps: yes
#[cfg(target_os = "oxide-kernel")]
pub fn restrict_siblings(cur: &Task, domain: Option<Arc<Domain>>,
                         set_no_new_privs: bool) -> Result<(), StartError> {
    let _exec_update = cur.thread_group.try_exec_update().ok_or(StartError::Restart)?;
    let txn = Arc::new(Transaction::new(domain, set_no_new_privs));

    let discovery = discover_until_stable(
        || {
            let mut found = false;
            let tgid = cur.tgid.load(Ordering::Acquire);
            for task in crate::registry::thread_group(tgid) {
                if task.tid != cur.tid { found |= enqueue(&txn, &task)?; }
            }
            Ok(found)
        },
        || {
            while !txn.all_prepared() {
                // Process context, no lock held. Class-specific yield ensures
                // a UP caller cannot starve the siblings whose ACKs it awaits.
                // SAFETY: syscall process context on the current task's stack;
                // no tracked lock is held across the scheduler handoff.
                unsafe { crate::live::sched_yield(); }
            }
        },
    );

    txn.phase.store(if discovery.is_ok() { COMMIT } else { ABORT }, Ordering::Release);
    while !txn.all_finished() {
        // SAFETY: syscall process context on the current task's stack; the
        // transaction guard is atomic state, not a lock held across schedule.
        unsafe { crate::live::sched_yield(); }
    }

    discovery?;
    if let Some(domain) = txn.domain.as_ref() {
        *cur.security.landlock_domain.lock() = Some(Arc::clone(domain));
    }
    if txn.set_no_new_privs { cur.security.no_new_privs.store(true, Ordering::Release); }
    Ok(())
}

impl crate::task_work::Callback for Transaction {
    /// # C: O(wait for group transaction)
    fn run(self: Arc<Self>, task: &Task, _token: crate::task_work::TaskWork) {
        self.prepared.fetch_add(1, Ordering::AcqRel);
        if !task.exiting.load(Ordering::Acquire) {
            while self.phase.load(Ordering::Acquire) == PREPARING {
                // SAFETY: the dispatcher runs unlocked on the owner's stack.
                #[cfg(target_os = "oxide-kernel")]
                unsafe { crate::live::sched_yield(); }
                #[cfg(not(target_os = "oxide-kernel"))]
                core::hint::spin_loop();
            }
            if self.phase.load(Ordering::Acquire) == COMMIT {
                if let Some(domain) = self.domain.as_ref() {
                    *task.security.landlock_domain.lock() = Some(Arc::clone(domain));
                }
                if self.set_no_new_privs { task.security.no_new_privs.store(true, Ordering::Release); }
            }
        }
        self.finished.fetch_add(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SchedClass;

    #[test]
    fn both_barriers_cover_every_enrolled_target() {
        let txn = Transaction::new(None, true);
        txn.expected.store(3, Ordering::Release);
        assert!(!txn.all_prepared());
        txn.prepared.store(3, Ordering::Release);
        assert!(txn.all_prepared());
        assert!(!txn.all_finished());
        txn.finished.store(3, Ordering::Release);
        assert!(txn.all_finished());
    }

    #[test]
    fn abort_and_exiting_target_acknowledge_without_committing_policy() {
        use crate::task_work::{Callback, TaskWork};
        use std::{sync::mpsc, time::Duration};

        let cancelled = Arc::new(Transaction::new(None, true));
        cancelled.expected.store(1, Ordering::Release);
        cancelled.phase.store(ABORT, Ordering::Release);
        let task = Task::new(0x7451, "abort", SchedClass::Normal { weight: 1024 });
        cancelled.clone().run(&task, TaskWork::try_new().unwrap());
        assert!(cancelled.all_prepared() && cancelled.all_finished());
        assert!(!task.security.no_new_privs.load(Ordering::Acquire));

        let preparing = Arc::new(Transaction::new(None, true));
        preparing.expected.store(1, Ordering::Release);
        let (sent, finished) = mpsc::channel();
        let callback = preparing.clone();
        let handle = std::thread::spawn(move || {
            task.exiting.store(true, Ordering::Release);
            callback.run(&task, TaskWork::try_new().unwrap());
            sent.send(task.security.no_new_privs.load(Ordering::Acquire)).unwrap();
        });
        let result = finished.recv_timeout(Duration::from_secs(3));
        // Let a wrongly waiting callback return so even the negative control
        // joins the thread and releases its test-owned objects.
        preparing.phase.store(ABORT, Ordering::Release);
        handle.join().unwrap();
        assert_eq!(result.expect("exiting target waited for the initiator"), false);
        assert!(preparing.all_prepared() && preparing.all_finished());
    }

    #[test]
    fn generations_are_nonzero_and_unique() {
        let a = Transaction::new(None, false);
        let b = Transaction::new(None, false);
        assert_ne!(a.id, 0);
        assert_ne!(a.id, b.id);
    }

    #[test]
    fn exec_and_tsync_share_one_writer_exclusion() {
        let task = Task::new(0x7450, "exec-tsync", SchedClass::Normal { weight: 1024 });
        let first = task.thread_group.try_exec_update().expect("first writer");
        assert!(task.thread_group.try_exec_update().is_none(), "second writer must restart");
        drop(first);
        assert!(task.thread_group.try_exec_update().is_some(), "guard drop must release writer");
    }

    #[test]
    fn a_clone_published_during_the_first_round_is_discovered_in_the_second() {
        // Round one queues an existing sibling. While that sibling is still
        // returning from clone(2), it publishes a child. The wait parks both;
        // round two must discover the child, and only round three is empty.
        let rounds = [true, true, false];
        let mut next = 0usize;
        let mut waits = 0usize;
        discover_until_stable(
            || { let found = rounds[next]; next += 1; Ok(found) },
            || { waits += 1; },
        ).unwrap();
        assert_eq!(next, 3, "discovery must continue through the first empty scan");
        assert_eq!(waits, 3, "every scan must close its preparation barrier");
    }
}
