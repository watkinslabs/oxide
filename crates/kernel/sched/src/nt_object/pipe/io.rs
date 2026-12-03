//! One pending pipe operation and the result that retires it.
//!
//! Every read, write, listen, flush and transceive is issued as a `PipeOp`.
//! An operation the pipe can finish at once returns `Issued::Done`; one it
//! must hold returns `Issued::Pending` and is later retired exactly once by
//! running its completion with the final `PipeResult`. Completions never run
//! under a pipe lock.

use alloc::{boxed::Box, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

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

/// Identity used by cancellation: issuing process, issuing thread and the
/// caller's IO_STATUS_BLOCK address.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PipeOpOwner { pub pid: u32, pub tid: u32, pub io_status: u64 }

/// One issued operation.
pub struct PipeOp {
    id: u64,
    owner: PipeOpOwner,
    completion: PipeCompletion,
}

impl PipeOp {
    pub fn new(owner: PipeOpOwner, completion: PipeCompletion) -> Self {
        Self { id: NEXT_OP.fetch_add(1, Ordering::Relaxed), owner, completion }
    }
    pub fn id(&self) -> u64 { self.id }
    pub fn owner(&self) -> PipeOpOwner { self.owner }
    pub(super) fn finish(self, result: PipeResult) { (self.completion)(result) }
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

/// Which operations a cancel request retires.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PipeCancel {
    /// `NtCancelIoFile`: every operation the calling thread issued.
    Thread { pid: u32, tid: u32 },
    /// `NtCancelIoFileEx`: operations of the process, one status block or all.
    Process { pid: u32, io_status: Option<u64> },
}

impl PipeCancel {
    pub const fn matches(&self, owner: PipeOpOwner) -> bool {
        match *self {
            Self::Thread { pid, tid } => owner.pid == pid && owner.tid == tid,
            Self::Process { pid, io_status: None } => owner.pid == pid,
            Self::Process { pid, io_status: Some(io) } => owner.pid == pid && owner.io_status == io,
        }
    }
}

/// Operations retired under a pipe lock, run after the lock is released.
pub(super) struct Retired {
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
