//! Owner-thread callbacks. Producers link preallocated nodes atomically.
//! The owner detaches a batch before running its callbacks.

use alloc::{alloc::alloc, boxed::Box, sync::Arc};
use core::{alloc::Layout, mem, ptr::{self, NonNull}, sync::atomic::{AtomicUsize, Ordering}};
use sync::TaskWorkLink;
use crate::Task;

// An aligned node address or an empty/closed head shares one word with the
// independent worker notification, read together on the signal fast path.
const WORKER: usize = 1;
const CLOSED: usize = 2;
const _: () = assert!(mem::align_of::<TaskWorkLink>() >= 4);

/// A payload retained through delivery. The callback can reuse its node.
pub trait Callback: Send + Sync {
    /// # C: callback-specific
    fn run(self: Arc<Self>, task: &Task, token: TaskWork);
}

#[repr(C)]
struct Node {
    link: TaskWorkLink,
    callback: Option<Arc<dyn Callback>>,
}

unsafe fn dispatch_owned(link: *mut TaskWorkLink, task: *const ()) {
    // SAFETY: link is the first repr(C) field of the detached Box<Node>.
    let mut node = unsafe { Box::from_raw(link.cast::<Node>()) };
    if task.is_null() { return; }
    let callback = node.callback.take().expect("queued task work without callback");
    // SAFETY: non-null context comes only from dispatch with its live task.
    callback.run(unsafe { &*task.cast::<Task>() }, TaskWork(node));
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
            ptr.write(Node { link: TaskWorkLink::new(dispatch_owned), callback: None });
            Some(Self(Box::from_raw(ptr)))
        }
    }
}

// Detached links have one owner. Each address can be reused between a
// producer's head load and successful CAS.
struct Batch(usize);

impl Iterator for Batch {
    type Item = NonNull<TaskWorkLink>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0 == 0 { return None; }
        let link = NonNull::new(ptr::with_exposed_provenance_mut::<TaskWorkLink>(self.0))?;
        // Detached ownership makes the intrusive next word exclusive here.
        self.0 = unsafe { link.as_ref() }.take_next();
        Some(link)
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        for link in self.by_ref() {
            // SAFETY: unwind cancellation owns each remaining detached link.
            unsafe { TaskWorkLink::dispatch(link.as_ptr(), ptr::null()); }
        }
    }
}

pub(crate) struct Queue {
    state: AtomicUsize,
}

impl Queue {
    /// Create an empty callback list. # C: O(1)
    pub(crate) fn new() -> Self { Self { state: AtomicUsize::new(0) } }
}

impl Drop for Queue {
    fn drop(&mut self) {
        let head = *self.state.get_mut() & !WORKER;
        if head != CLOSED { drop(Batch(head)); }
    }
}

impl Task {
    /// Interrupt a dedicated worker's wait for cancellation or shutdown.
    /// # C: O(1)
    pub fn set_worker_notify(&self) {
        self.task_work.state.fetch_or(WORKER, Ordering::Release);
        crate::exit_to_user::set(self, crate::exit_to_user::work::NOTIFY_SIGNAL);
    }

    /// Consume the worker wakeup without disturbing queued callbacks.
    /// # C: O(1)
    pub fn clear_worker_notify(&self) {
        self.task_work.state.fetch_and(!WORKER, Ordering::Release);
        crate::exit_to_user::reconcile(self, crate::exit_to_user::work::NOTIFY_SIGNAL, || self.notified());
    }

    /// Read the callback and worker notification reasons together. # C: O(1)
    pub(crate) fn notified(&self) -> bool {
        let state = self.task_work.state.load(Ordering::Acquire);
        state != 0 && state != CLOSED
    }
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
    let TaskWork(mut node) = token;
    node.callback = Some(payload);
    let raw = Box::into_raw(node);
    // SAFETY: link is the first repr(C) field and the Box keeps it live until admission.
    let work = unsafe { NonNull::new_unchecked(ptr::addr_of_mut!((*raw).link)) };
    match link_raw(target, work) {
        Ok(was_empty) => Ok(was_empty),
        Err(()) => {
            // SAFETY: admission failed, so the unpublished Box is still ours.
            let mut node = unsafe { Box::from_raw(raw) };
            let erased = node.callback.take().expect("unpublished callback");
            // SAFETY: the erased Arc came from this call's Arc<T>.
            let payload = unsafe { Arc::from_raw(Arc::into_raw(erased).cast::<T>()) };
            Err((TaskWork(node), payload))
        }
    }
}

fn link_raw(target: &Task, link: NonNull<TaskWorkLink>) -> Result<bool, ()> {
    let state = &target.task_work.state;
    let mut observed = state.load(Ordering::Acquire);
    loop {
        let head = observed & !WORKER;
        if head == CLOSED { return Err(()); }
        // This producer exclusively owns the unpublished intrusive header.
        unsafe { link.as_ref() }.set_next(head);
        let next = link.as_ptr().expose_provenance() | (observed & WORKER);
        match state.compare_exchange_weak(observed, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                crate::exit_to_user::set(target, crate::exit_to_user::work::NOTIFY_SIGNAL);
                return Ok(head == 0);
            }
            Err(current) => observed = current,
        }
    }
}

#[cfg(any(target_os = "oxide-kernel", feature = "hosted", test))]
#[path = "vfs.rs"]
mod vfs_cleanup;
#[cfg(any(target_os = "oxide-kernel", feature = "hosted", test))]
pub use vfs_cleanup::install_vfs_cleanup;

/// Whether this task has callbacks to run at its next safe point.
/// # C: O(1)
pub fn pending(task: &Task) -> bool {
    let head = task.task_work.state.load(Ordering::Acquire) & !WORKER;
    head != 0 && head != CLOSED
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
        let state = &task.task_work.state;
        let mut observed = state.load(Ordering::Acquire);
        let batch = loop {
            let head = observed & !WORKER;
            if head == CLOSED || (head == 0 && !closing) {
                crate::exit_to_user::reconcile(task, crate::exit_to_user::work::NOTIFY_SIGNAL, || task.notified());
                return;
            }
            // Leave admission open throughout callback execution. Only an
            // observed empty head can transition to CLOSED.
            let next = (observed & WORKER) | if head == 0 { CLOSED } else { 0 };
            match state.compare_exchange_weak(observed, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) if head == 0 => {
                    crate::exit_to_user::reconcile(task, crate::exit_to_user::work::NOTIFY_SIGNAL, || task.notified());
                    return;
                }
                Ok(_) => break Batch(head),
                Err(current) => observed = current,
            }
        };
        for link in batch {
            // SAFETY: the detached queue owns this live link and task context.
            unsafe { TaskWorkLink::dispatch(link.as_ptr(), ptr::from_ref(task).cast()); }
            #[cfg(any(target_os = "oxide-kernel", feature = "hosted", test))]
            crate::live::cond_resched();
        }
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
