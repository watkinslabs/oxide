//! Canonical Task-owned native creation/attachment state (`31n§2`).

use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use sync::{Spinlock, TaskList};

// All 32-bit NTSTATUS values are valid, including zero and u32::MAX.
const NO_TERMINATION: u64 = 1 << 32;

pub struct Attachment {
    state: Spinlock<State, TaskList>,
    terminate: AtomicU64,
    /// The native side is starting this thread and it has not entered PE:
    /// the process's initial thread before its runtime entry, a natively
    /// created thread before ENTER. NT suspension waits it out (`starting`).
    starting: AtomicBool,
    /// Creators waiting for the start to end (`wait_started`).
    started: crate::live::WaitList,
}

impl Attachment {
    /// Create detached native state with no pending terminal request. # C: O(1)
    pub const fn new() -> Self {
        Self { state: Spinlock::new(State::new()), terminate: AtomicU64::new(NO_TERMINATION),
            starting: AtomicBool::new(false), started: crate::live::WaitList::new() }
    }

    /// Mark the thread as started by its native side, before it can run.
    /// # C: O(1)
    pub fn begin_start(&self) { self.starting.store(true, Ordering::Release); }

    /// Whether the native side is still starting the thread: it runs the
    /// work an NT kernel does before a thread's first instruction (process
    /// start, attachment), so an NT suspension does not hold it until it
    /// enters PE, where its startup record is its context. # C: O(1)
    pub fn starting(&self) -> bool { self.starting.load(Ordering::Acquire) }

    /// The start ended: the thread entered PE, or is exiting without having
    /// done so. Wakes the creators waiting in `wait_started`. # C: O(waiters)
    pub fn finish_start(&self) {
        if self.starting.swap(false, Ordering::AcqRel) { self.started.wake_all(); }
    }

    /// Wait until the thread's native start ended, as creation completes
    /// once the new thread sits at its start entry. False when a fatal
    /// signal ended the wait. # Sleeps: yes; # C: O(1) plus the wait
    /// # SAFETY: process context of a system service, no lock held.
    pub unsafe fn wait_started(&self) -> bool {
        // SAFETY: forwarded caller contract; `finish_start` publishes the
        // cleared flag before waking this list.
        unsafe { crate::live::wait_event_killable(&self.started, || !self.starting()) == crate::WaitOutcome::Ready }
    }

    /// Acquire the attachment lock for state transitions. # C: O(1) uncontended
    #[track_caller]
    pub fn lock(&self) -> Guard<'_> { Guard { state: self.state.lock(), owner: self } }

    /// Read the canonical pending status without taking a lock on every user return. # C: O(1)
    pub fn pending_termination(&self) -> Option<u32> {
        self.terminate.load(Ordering::Acquire).try_into().ok()
    }
}

pub struct Guard<'a> {
    state: sync::Guard<'a, State, TaskList>,
    owner: &'a Attachment,
}

impl Deref for Guard<'_> {
    type Target = State;
    fn deref(&self) -> &State { &self.state }
}
impl DerefMut for Guard<'_> {
    fn deref_mut(&mut self) -> &mut State { &mut self.state }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase { Preparing, Ready, Published, Running, Returning }

#[derive(Clone, Copy)]
pub struct Request {
    pub generation: u64, pub output: u64, pub start: u64, pub parameter: u64,
    pub stack_size: u64, pub stack_commit: u64, pub suspended: bool, pub child: Option<u32>,
    /// Granted access of the published handle.
    pub access: u32,
    /// System thread: `start` is a native routine, never a PE entry (`31n§2`).
    pub system: bool,
    /// The creation's `THREAD_CREATE_FLAGS_*` word: loader flags for the
    /// new TEB, the process-freeze bypass.
    pub create_flags: u32,
    /// The handle published for a creation whose `output` is zero: one the
    /// kernel hands on (a thread created for another process) rather than
    /// writes to the creator's memory.
    pub published: Option<u32>,
}

#[derive(Clone, Copy)]
pub struct Child {
    pub creator: u32, pub generation: u64, pub phase: Phase,
    pub stack: u64, pub size: u64, pub start: u64, pub parameter: u64,
    pub system: bool,
}

/// The stack a thread's exit releases. The TEB's deallocation-stack word
/// names it, and a fiber switch moves that word to the running fiber's stack:
/// a thread that exits while running a fiber releases that fiber's stack and
/// leaves its own to the fiber still owning it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExitStack {
    /// The stack the thread was created with: `[stack, stack + size)`.
    Created { stack: u64, size: u64 },
    /// The allocation based at the address the TEB names.
    Allocation(u64),
    /// The TEB names no stack.
    None,
}

impl Child {
    /// Which stack an exit releases, given the TEB's deallocation-stack word.
    /// # C: O(1)
    pub fn exit_stack(&self, deallocation: u64) -> ExitStack {
        if deallocation == 0 { return ExitStack::None; }
        if deallocation >= self.stack && deallocation - self.stack < self.size { ExitStack::Created { stack: self.stack, size: self.size } }
        else { ExitStack::Allocation(deallocation) }
    }
}

pub struct State {
    pub generation: u64, pub request: Option<Request>, pub child: Option<Child>,
    /// Architecture syscall frame saved at native ENTER, never a second task context.
    pub resume: Option<[u64; 40]>,
}

impl State {
    /// Empty per-Task attachment state. # C: O(1)
    pub const fn new() -> Self {
        Self { generation: 0, request: None, child: None, resume: None }
    }
    /// Windows callbacks require completed native attachment and PE entry. # C: O(1)
    pub fn callbacks_ready(&self) -> bool { self.child.is_none_or(|child| child.phase == Phase::Running) }
    /// A system thread: excluded from the process's thread enumeration and
    /// last-thread accounting, refuses APCs and context access (`31n§2`). # C: O(1)
    pub fn system_thread(&self) -> bool { self.child.is_some_and(|child| child.system) }
    /// Native teardown cannot be parked by an NT suspend request. # C: O(1)
    pub fn returning(&self) -> bool { self.child.is_some_and(|child| child.phase == Phase::Returning) }
    /// Admit each attachment transition exactly once. # C: O(1)
    pub fn advance(&mut self, from: Phase, to: Phase) -> bool {
        if !matches!((from, to), (Phase::Preparing, Phase::Ready) | (Phase::Ready, Phase::Published)
            | (Phase::Published, Phase::Running) | (Phase::Running, Phase::Returning)) { return false; }
        let Some(child) = self.child.as_mut() else { return false; };
        if child.phase != from { return false; }
        child.phase = to;
        true
    }
}

impl Guard<'_> {
    /// Native frames and in-flight factories must finish before forced PE return. # C: O(1)
    pub fn termination_ready(&self, pe_pc: bool) -> bool {
        pe_pc && self.request.is_none() && self.resume.is_some() && self.owner.pending_termination().is_some()
            && self.child.is_some_and(|child| child.phase == Phase::Running)
    }
    /// Retire attachment-owned deferred work when its child exits. # C: O(1)
    pub fn take_exiting_child(&mut self) -> Option<Child> {
        let child = self.child.take()?;
        self.resume = None;
        self.owner.terminate.store(NO_TERMINATION, Ordering::Release);
        Some(child)
    }
    /// First native terminal request wins; absent/native-finished tasks cannot restart. # C: O(1)
    pub fn request_termination(&mut self, status: u32) -> bool {
        if self.child.is_none() { return false; }
        if !self.returning() && self.owner.pending_termination().is_none() {
            self.owner.terminate.store(u64::from(status), Ordering::Release);
        }
        true
    }
    /// Consume the saved native continuation once, preserving a queued forced status. # C: O(1)
    pub fn finish(&mut self, status: u32) -> Option<([u64; 40], u32)> {
        if !self.child.is_some_and(|child| child.phase == Phase::Running) { return None; }
        let frame = self.resume.take()?;
        self.child.as_mut()?.phase = Phase::Returning;
        let status = self.owner.pending_termination().unwrap_or(status);
        self.owner.terminate.store(NO_TERMINATION, Ordering::Release);
        Some((frame, status))
    }
}

/// Whether `START` resumes a thread at the runtime's start entry: its native
/// start is under way, it is the process's initial thread (an attached
/// thread enters through ENTER), the process recorded its runtime entries,
/// and the resume has the start-entry form, so a context request before the
/// thread runs reads and writes its startup record (`at_start_entry`). # C: O(1)
pub fn start_admitted(starting: bool, attached: bool, init_thunk: Option<u64>, entry: u64, stack: u64, record: u64) -> bool {
    starting && !attached
        && init_thunk.is_some_and(|thunk| crate::nt_exception::thread_context::at_start_entry(entry, stack, record, thunk))
}

/// The task-work entry that carries a termination request to its target:
/// queuing it sets the notify-signal work bit, so an interruptible wait the
/// target sleeps in ends and the return-to-user path, which runs the pending
/// termination first, unwinds the thread. A terminated thread's waits end as
/// the thread does. The callback itself has nothing left to do.
struct TerminationKick;

impl crate::task_work::Callback for TerminationKick {
    fn run(self: alloc::sync::Arc<Self>, _task: &crate::Task, _token: crate::task_work::TaskWork) {}
}

/// Interrupt `task`'s current wait so its pending termination runs. False
/// when no entry could be reserved or the task's work queue is closed (it is
/// already exiting). # Ctx: process; # C: O(1) allocation plus wake
pub fn kick_termination(task: &alloc::sync::Arc<crate::Task>) -> bool {
    let Some(token) = crate::task_work::TaskWork::try_new() else { return false; };
    crate::task_work::add(task, token, alloc::sync::Arc::new(TerminationKick)).is_ok()
}

#[cfg(test)]
#[path = "nt_native_thread/tests.rs"]
mod tests;
