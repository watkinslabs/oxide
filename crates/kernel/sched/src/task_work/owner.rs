//! Owner-thread callbacks. Remote publishers link preallocated nodes under
//! an IRQ-safe lock. The target detaches a batch before invoking callbacks.

use alloc::{alloc::alloc, boxed::Box, sync::Arc};
use core::{alloc::Layout, sync::atomic::{AtomicU8, Ordering}};
use sync::{Spinlock, TaskList};
use crate::{registry::RegIrq, Task};

const CALLBACK: u8 = 1;
const WORKER: u8 = 2;

/// A payload retained through delivery. The callback can reuse its node.
pub trait Callback: Send + Sync {
    /// # C: callback-specific
    fn run(self: Arc<Self>, task: &Task, token: TaskWork);
}

struct Node {
    next: Option<Box<Node>>,
    callback: Option<Arc<dyn Callback>>,
}

/// A unique, preallocated queue entry. A rejected enqueue returns ownership.
pub struct TaskWork(Box<Node>);

impl TaskWork {
    /// Reserve one entry before publishing a request.
    /// # Ctx: process
    /// # C: O(1) allocation
    pub fn try_new() -> Option<Self> {
        // SAFETY: allocate precisely the layout Box<Node> will deallocate.
        // Check for failure and initialize every field before taking ownership.
        unsafe {
            let ptr = alloc(Layout::new::<Node>()).cast::<Node>();
            if ptr.is_null() { return None; }
            ptr.write(Node { next: None, callback: None });
            Some(Self(Box::from_raw(ptr)))
        }
    }
}

struct List {
    head: Option<Box<Node>>,
    closed: bool,
}

pub(crate) struct Queue {
    list: Spinlock<List, TaskList>,
    notify: AtomicU8,
}

impl Queue {
    /// Create an empty callback list. # C: O(1)
    pub(crate) fn new() -> Self {
        Self { list: Spinlock::new(List { head: None, closed: false }), notify: AtomicU8::new(0) }
    }
}

impl Task {
    /// Interrupt a dedicated worker's wait for cancellation or shutdown.
    /// # C: O(1)
    pub fn set_worker_notify(&self) { self.task_work.notify.fetch_or(WORKER, Ordering::Release); }

    /// Consume the worker wakeup without disturbing queued callbacks.
    /// # C: O(1)
    pub fn clear_worker_notify(&self) { self.task_work.notify.fetch_and(!WORKER, Ordering::Release); }

    /// Read the callback and worker notification bits. # C: O(1)
    pub(crate) fn notified(&self) -> bool { self.task_work.notify.load(Ordering::Acquire) != 0 }
}

/// Queue a callback to its task, or return its token and payload after close.
/// # Ctx: any, including IRQ
/// # C: O(1) plus scheduler wake
pub fn add<T: Callback + 'static>(target: &Arc<Task>, token: TaskWork, payload: Arc<T>)
    -> Result<(), (TaskWork, Arc<T>)>
{
    let was_empty = link(target, token, payload)?;
    #[cfg(any(target_os = "oxide-kernel", feature = "hosted", test))]
    if was_empty { crate::live::signal_wake_up(target); }
    #[cfg(not(any(target_os = "oxide-kernel", feature = "hosted", test)))]
    let _ = was_empty;
    Ok(())
}

/// Admit work for the running user task's next return. Publishing the work bit
/// suffices for the current task, which already owns the CPU.
/// # C: O(1)
pub fn add_current<T: Callback + 'static>(token: TaskWork, payload: Arc<T>)
    -> Result<(), (TaskWork, Arc<T>)>
{
    let Some(task) = crate::current() else { return Err((token, payload)); };
    add_resume(task, token, payload)
}

fn add_resume<T: Callback + 'static>(task: &Task, token: TaskWork, payload: Arc<T>)
    -> Result<(), (TaskWork, Arc<T>)>
{
    if task.kernel_thread.load(Ordering::Acquire) { return Err((token, payload)); }
    link(task, token, payload).map(|_| ())
}

fn link<T: Callback + 'static>(target: &Task, token: TaskWork, payload: Arc<T>)
    -> Result<bool, (TaskWork, Arc<T>)>
{
    let mut list = target.task_work.list.lock_irqsave::<RegIrq>();
    if list.closed { return Err((token, payload)); }
    let was_empty = list.head.is_none();
    let TaskWork(mut node) = token;
    node.next = list.head.take();
    node.callback = Some(payload);
    list.head = Some(node);
    target.task_work.notify.fetch_or(CALLBACK, Ordering::Release);
    Ok(was_empty)
}

#[cfg(any(target_os = "oxide-kernel", feature = "hosted", test))]
#[path = "mount.rs"]
mod mount;
#[cfg(any(target_os = "oxide-kernel", feature = "hosted", test))]
pub use mount::install_mount_cleanup;

/// Whether this task has callbacks to run at its next safe point.
/// # C: O(1)
pub fn pending(task: &Task) -> bool {
    task.task_work.notify.load(Ordering::Acquire) & CALLBACK != 0
}

/// Dispatch admitted callbacks on the current task's stack.
/// # Ctx: current task, sleepable
/// # C: O(queued callbacks) plus callback bodies
pub fn run(task: &Task) { dispatch(task, false); }

/// Drain through the last callback and atomically close admission when empty.
/// # Ctx: exiting current task, sleepable, after I/O cancellation
/// # C: O(queued callbacks) plus callback bodies
pub fn close(task: &Task) { dispatch(task, true); }

fn dispatch(task: &Task, closing: bool) {
    let current = crate::current().expect("task work requires a current task");
    dispatch_as(current, task, closing);
}

fn dispatch_as(current: &Task, task: &Task, closing: bool) {
    assert!(core::ptr::eq(task, current), "task work requires its owner");
    hal::kassert!(!crate::preempt::in_atomic() && !crate::preempt::irqs_disabled(),
        "task work requires sleepable context");
    drain(current, closing);
}

fn drain(task: &Task, closing: bool) {
    loop {
        let mut batch = {
            let mut list = task.task_work.list.lock_irqsave::<RegIrq>();
            task.task_work.notify.fetch_and(!CALLBACK, Ordering::Release);
            if list.head.is_none() {
                if closing { list.closed = true; }
                return;
            }
            list.head.take()
        };
        while let Some(mut node) = batch {
            batch = node.next.take();
            let callback = node.callback.take().expect("queued task work without callback");
            callback.run(task, TaskWork(node));
            #[cfg(any(target_os = "oxide-kernel", feature = "hosted", test))]
            crate::live::cond_resched();
        }
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
