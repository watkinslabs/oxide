//! One pending pipe operation and the result that retires it.
//!
//! Every read, write, listen, flush and transceive is issued as a `PipeOp`.
//! An operation the pipe can finish at once returns `Issued::Done`; one it
//! must hold returns `Issued::Pending` and is later retired exactly once by
//! running its completion with the final `PipeResult`. Completions never run
//! under a pipe lock.

use alloc::{boxed::Box, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use super::super::IoOwner;

static NEXT_OP: AtomicU64 = AtomicU64::new(1);

/// Final outcome of one pipe operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PipeResult {
    pub status: u32,
    pub information: usize,
    /// Bytes a read returns; empty for every other operation.
    pub data: Vec<u8>,
}

impl PipeResult {
    pub const fn status(status: u32) -> Self { Self { status, information: 0, data: Vec::new() } }
    pub const fn transferred(status: u32, information: usize) -> Self { Self { status, information, data: Vec::new() } }
}

/// Completion run once, outside every pipe lock, with the final result.
pub type PipeCompletion = Box<dyn FnOnce(PipeResult) + Send>;

/// One issued operation.
pub struct PipeOp {
    id: u64,
    owner: IoOwner,
    completion: PipeCompletion,
}

impl PipeOp {
    pub fn new(owner: IoOwner, completion: PipeCompletion) -> Self {
        Self { id: NEXT_OP.fetch_add(1, Ordering::Relaxed), owner, completion }
    }
    pub fn id(&self) -> u64 { self.id }
    pub fn owner(&self) -> IoOwner { self.owner }
    pub(in super::super) fn finish(self, result: PipeResult) { (self.completion)(result) }
}

/// Outcome of issuing one operation.
#[derive(Debug, Eq, PartialEq)]
pub enum Issued {
    /// Finished before the service returned; the completion was not run.
    Done(PipeResult),
    /// Refused before it was queued; nothing is reported through the I/O status.
    Failed(u32),
    /// Held by the pipe; its completion runs when it retires.
    Pending,
}

/// Operations retired under a pipe or mailslot lock, run after the lock is
/// released.
pub(in super::super) struct Retired {
    pub own: Option<u64>,
    pub own_result: Option<PipeResult>,
    pub list: Vec<(PipeOp, PipeResult)>,
}

impl Retired {
    pub fn new(own: Option<u64>) -> Self { Self { own, own_result: None, list: Vec::new() } }
    /// Retire `op`; the issuing operation's own result is kept for `Done`.
    pub fn push(&mut self, op: PipeOp, result: PipeResult) {
        if self.own == Some(op.id()) { self.own_result = Some(result); return; }
        self.list.push((op, result));
    }
    /// Run every foreign completion; return the issuing operation's result.
    pub fn run(self) -> Option<PipeResult> {
        for (op, result) in self.list { op.finish(result); }
        self.own_result
    }
}

/// How a synchronous issuer's wait for its operation ended.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Retirement { Retired, Alerted, UserApc, Killed, TimedOut }

/// A handle object operations are issued through: whether its I/O completes
/// before the service returns, how a synchronous issuer waits, and how one
/// held operation is withdrawn.
pub trait IoIssuer {
    /// Whether this handle's I/O completes before the service returns.
    fn synchronous(&self) -> bool;
    /// Whether a synchronous wait on this handle is alertable.
    fn alertable(&self) -> bool;
    /// Retire one held operation as cancelled. # C: O(ops)
    fn cancel_op(&self, id: u64) -> bool;
    /// Block until `done` holds after an operation retired, until
    /// `deadline_ns` passes (0: never), or, when `apc` is given, until a
    /// user APC is queued; only a fatal signal otherwise ends the wait.
    /// # Sleeps: yes
    /// # Safety: process context holding no pipe or mailslot lock.
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    unsafe fn wait_retired(&self, done: impl FnMut() -> bool, apc: Option<&crate::nt_apc::Queue>, deadline_ns: u64) -> Retirement;
}

/// Shared synchronous wait over `waiters`. # Sleeps: yes
/// # Safety: process context holding no lock `waiters` is woken under.
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub(in super::super) unsafe fn wait_retired_on(waiters: &crate::live::WaitList, mut done: impl FnMut() -> bool,
                                               apc: Option<&crate::nt_apc::Queue>, deadline_ns: u64) -> Retirement {
    let mut alerted = false;
    // SAFETY: the caller is process context holding no pipe or mailslot
    // lock; retirement wakes `waiters` after its lock is released.
    let outcome = unsafe { crate::live::wait_event::wait_nt(waiters, crate::WaitState::Killable, apc.is_some(), deadline_ns, timekeeper::monotonic_ns, || {
        if done() { return true; }
        alerted = apc.is_some_and(|queue| queue.wait_pending(timekeeper::monotonic_ns()));
        alerted
    }) };
    match outcome {
        crate::WaitOutcome::Ready if alerted && !done() => {
            if apc.is_some_and(|queue| queue.take_wait_alert()) { Retirement::Alerted } else { Retirement::UserApc }
        }
        crate::WaitOutcome::Ready => Retirement::Retired,
        crate::WaitOutcome::TimedOut => Retirement::TimedOut,
        crate::WaitOutcome::Interrupted => Retirement::Killed,
    }
}
