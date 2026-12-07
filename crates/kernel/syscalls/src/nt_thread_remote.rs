//! A thread created in another process (`CreateRemoteThread`).
//!
//! The target process creates the thread itself: one of its threads runs
//! the creation as a task-work callback on its own stack, in its own address
//! space and through its own runtime (`nt_thread_create::spawn` with the
//! request `nt_thread_create_args::on_behalf` makes), so the stack, TEB and
//! entry record are mapped by the target's address space under that
//! address space's own locks. The new thread's handle is then moved from
//! the target's table to the caller's, carrying every thread right, and the
//! caller, blocked meanwhile, writes it out. A caller of the target's own
//! process runs the request in place. A target whose threads are all
//! suspended (a debugger's freeze) runs it as system work: the creation and
//! the native factory callback it makes complete while the runner stays
//! suspended (`Task::nt_suspend_deferred`), and the new thread starts and
//! stops at its start entry, so nothing waits on a target thread resuming.

#![cfg(target_os = "oxide-kernel")]

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};
use sched::{nt_object::{NtHandle, NtHandleTable}, task_work, thread_group::ThreadGroup, Task};
use sync::{Spinlock, TaskList as TaskListClass};
use crate::nt_thread_create_args::{self as abi, Args};

const STATUS_PROCESS_IS_TERMINATING: u64 = 0xc000_010a;
const STATUS_THREAD_IS_TERMINATING: u64 = 0xc000_004b;
const STATUS_NO_MEMORY: u64 = 0xc000_0017;

/// One creation a target thread runs for a caller.
struct Request {
    args: Args,
    caller: Arc<ThreadGroup>,
    done: AtomicBool,
    result: Spinlock<Option<Result<NtHandle, u64>>, TaskListClass>,
    waiters: sched::live::WaitList,
}

impl task_work::Callback for Request {
    fn run(self: Arc<Self>, task: &Task, _token: task_work::TaskWork) {
        let result = in_target(task, &self.args, &self.caller.nt_handles);
        *self.result.lock() = Some(result);
        self.done.store(true, Ordering::Release);
        self.waiters.wake_all();
    }
}

/// Run the creation in `task`'s process and move the handle to `caller`.
/// # C: O(log N_vmas); # Sleeps: yes
fn in_target(task: &Task, args: &Args, caller: &NtHandleTable) -> Result<NtHandle, u64> {
    let table = task.thread_group.nt_handles();
    let raw = crate::nt_thread_create::spawn(task, table, args)?.ok_or(STATUS_NO_MEMORY)?;
    let own = NtHandle::from_raw(raw);
    let moved = table.get(own, 0).and_then(|object| caller.insert(object, abi::THREAD_ALL_ACCESS));
    let _ = table.close(own);
    moved.ok_or(STATUS_NO_MEMORY)
}

/// The target thread that runs the creation (`nt_suspend::creation_runner`).
/// # C: O(N_tasks)
fn runner(target: &ThreadGroup) -> Option<Arc<Task>> {
    let tgid = target.leader_task()?.tgid.load(Ordering::Acquire);
    let live: alloc::vec::Vec<Arc<Task>> = sched::registry::thread_group(tgid).into_iter().filter(|task| !task.reaped.load(Ordering::Acquire)
        && !task.kernel_thread.load(Ordering::Acquire)).collect();
    sched::live::nt_suspend::creation_runner(&live)
}

/// Create a thread in the process `target` names for the caller `cur`.
/// Returns the handle installed in `table` (every thread right).
/// # C: O(log N_vmas); # Sleeps: yes (until the target ran the request)
pub(crate) fn create(cur: &Task, table: &NtHandleTable, target: &Task, a: &Args) -> Result<NtHandle, u64> {
    let run = abi::on_behalf(a);
    if Arc::ptr_eq(&target.thread_group, &cur.thread_group) { return in_target(cur, &run, table); }
    let runner = runner(&target.thread_group).ok_or(STATUS_PROCESS_IS_TERMINATING)?;
    let request = Arc::new(Request { args: run, caller: Arc::clone(&cur.thread_group), done: AtomicBool::new(false),
        result: Spinlock::new(None), waiters: sched::live::WaitList::new() });
    let token = task_work::TaskWork::try_new().ok_or(STATUS_NO_MEMORY)?;
    // The creation is system work: a suspended runner runs it and stays
    // suspended, as the object server runs a system APC.
    if sched::live::nt_suspend::add_system_work(&runner, token, Arc::clone(&request)).is_err() { return Err(STATUS_PROCESS_IS_TERMINATING); }
    // SAFETY: process context of a syscall; the predicate reads the request
    // state its runner publishes before waking this list.
    let outcome = unsafe { sched::live::wait_event_killable(&request.waiters, || request.done.load(Ordering::Acquire)) };
    if outcome != sched::WaitOutcome::Ready { return Err(STATUS_THREAD_IS_TERMINATING); }
    let result = request.result.lock().take();
    result.unwrap_or(Err(STATUS_NO_MEMORY))
}
