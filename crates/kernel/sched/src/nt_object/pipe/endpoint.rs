//! One handle object's view of a pipe instance end.
//!
//! Duplicated handles share the endpoint; closing its last handle closes
//! the end, even while a blocked operation still references the endpoint,
//! so that operation retires with `STATUS_PIPE_BROKEN` (or a pending listen
//! with `STATUS_HANDLES_CLOSED`). Closing a server end also retires the
//! instance, unpublishing the pipe name with its last instance. A final drop
//! with no handle ever closed (an endpoint never inserted) closes it too.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};

use super::instance::{NtPipeInstance, NtPipeLocalInfo, NtPipePeek, NtPipeSide};
use super::io::{Issued, PipeOp};
use super::super::IoCancel;
use super::named::NtPipe;
use super::uapi::{CLIENT_PROCESS_ID, FILE_SYNCHRONOUS_IO, FILE_SYNCHRONOUS_IO_ALERT, SERVER_PROCESS_ID, STATUS_ILLEGAL_FUNCTION, STATUS_INFO_LENGTH_MISMATCH, STATUS_NOT_SUPPORTED};

/// How a synchronous issuer's wait for its operation ended.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Retirement { Retired, UserApc, Killed }

pub struct NtPipeEndpoint {
    instance: Arc<NtPipeInstance>,
    side: NtPipeSide,
    generation: u64,
    options: u32,
    closed: AtomicBool,
}

impl NtPipeEndpoint {
    /// The server end of a freshly started instance.
    pub fn server(instance: Arc<NtPipeInstance>, options: u32) -> Self {
        Self { instance, side: NtPipeSide::Server, generation: 0, options, closed: AtomicBool::new(false) }
    }

    /// Open a client end on the oldest listening instance of `pipe`.
    /// # C: O(listeners)
    pub fn connect(pipe: &NtPipe, access: u32, options: u32) -> Result<Self, u32> {
        let (instance, generation) = pipe.connect(access)?;
        Ok(Self { instance, side: NtPipeSide::Client, generation, options, closed: AtomicBool::new(false) })
    }

    pub fn side(&self) -> NtPipeSide { self.side }
    pub fn pipe(&self) -> &Arc<NtPipe> { self.instance.pipe() }
    pub fn instance(&self) -> &Arc<NtPipeInstance> { &self.instance }
    /// Whether this handle's I/O completes before the service returns.
    pub fn synchronous(&self) -> bool { self.options & FILE_SYNCHRONOUS_IO != 0 }

    pub fn read(&self, capacity: usize, op: PipeOp) -> Issued { self.instance.read(self.side, self.generation, capacity, op) }
    pub fn write(&self, data: Vec<u8>, op: PipeOp) -> Issued { self.instance.write(self.side, self.generation, data, op) }
    pub fn flush(&self, op: PipeOp) -> Issued { self.instance.flush(self.side, self.generation, op) }
    pub fn transceive(&self, data: Vec<u8>, capacity: usize, op: PipeOp) -> Issued {
        self.instance.transceive(self.side, self.generation, data, capacity, op)
    }

    /// `FSCTL_PIPE_LISTEN`; a client end refuses it. # C: O(1)
    pub fn listen(&self, op: PipeOp) -> Issued {
        if self.side != NtPipeSide::Server { return Issued::Failed(STATUS_ILLEGAL_FUNCTION); }
        let (issued, relisted) = self.instance.listen(op);
        if relisted { self.instance.pipe().add_listener(&self.instance); }
        #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))] self.instance.pipe().waiters.wake_all();
        issued
    }

    /// `FSCTL_PIPE_DISCONNECT`; only the server end implements it. # C: O(messages + ops)
    pub fn disconnect(&self) -> u32 {
        if self.side != NtPipeSide::Server { return STATUS_NOT_SUPPORTED; }
        self.instance.disconnect()
    }

    /// `NtCancelIoFile[Ex]` over operations issued through this end. # C: O(ops)
    pub fn cancel(&self, cancel: IoCancel) -> bool {
        self.instance.cancel(self.side, self.generation, |op| cancel.matches(op.owner()))
    }

    /// Retire one held operation as cancelled. # C: O(ops)
    pub fn cancel_op(&self, id: u64) -> bool { self.instance.cancel(self.side, self.generation, |op| op.id() == id) }

    /// Record the process that opened this end. # C: O(1)
    pub fn set_process(&self, pid: u32) { self.instance.pids[self.side_index()].store(pid, Ordering::Release); }

    fn side_index(&self) -> usize { if self.side == NtPipeSide::Server { 0 } else { 1 } }

    /// `FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE`: `ClientProcessId` or
    /// `ServerProcessId` (the attribute name with its terminator) as one
    /// `ULONG`; another name is `STATUS_ILLEGAL_FUNCTION`, an output under
    /// four bytes `STATUS_INFO_LENGTH_MISMATCH`. # C: O(name)
    pub fn connection_attribute(&self, name: &[u8], output_length: usize) -> Result<[u8; 4], u32> {
        let side = match name {
            CLIENT_PROCESS_ID => 1,
            SERVER_PROCESS_ID => 0,
            _ => return Err(STATUS_ILLEGAL_FUNCTION),
        };
        if output_length < 4 { return Err(STATUS_INFO_LENGTH_MISMATCH); }
        Ok(self.instance.pids[side].load(Ordering::Acquire).to_le_bytes())
    }

    pub fn peek(&self, capacity: usize) -> Result<NtPipePeek, u32> { self.instance.peek(self.side, self.generation, capacity) }
    pub fn modes(&self) -> Result<[u32; 2], u32> { self.instance.modes(self.side, self.generation) }
    pub fn set_modes(&self, read_mode: u32, completion_mode: u32) -> u32 {
        self.instance.set_modes(self.side, self.generation, read_mode, completion_mode)
    }
    pub fn local_information(&self) -> Result<NtPipeLocalInfo, u32> { self.instance.local_information(self.side, self.generation) }

    /// Whether a synchronous wait on this end is alertable. # C: O(1)
    pub fn alertable(&self) -> bool { self.options & FILE_SYNCHRONOUS_IO_ALERT != 0 }

    /// Block until `done` holds after an operation through this end retired,
    /// or, on an alertable end (`apc`), until a user APC is queued: the
    /// operation then stays pending and reports when it retires. Only a
    /// fatal signal otherwise ends the wait. # Sleeps: yes
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait_retired(&self, mut done: impl FnMut() -> bool, apc: Option<&crate::nt_apc::Queue>) -> Retirement {
        let mut alerted = false;
        // SAFETY: the caller is a native NT service in process context holding
        // no pipe lock; retirement wakes the instance wait list after unlock.
        let outcome = unsafe { crate::live::wait_event(&self.instance.waiters, crate::WaitState::Killable, 0, || 0, || {
            if done() { return true; }
            alerted = apc.is_some_and(|queue| queue.alertable_pending(timekeeper::monotonic_ns()));
            alerted
        }) };
        match outcome {
            crate::WaitOutcome::Ready if alerted && !done() => Retirement::UserApc,
            crate::WaitOutcome::Ready => Retirement::Retired,
            _ => Retirement::Killed,
        }
    }
}

impl NtPipeEndpoint {
    /// Close this end once: the handle table calls it when the last handle
    /// to the endpoint's object closes. # C: O(messages + ops)
    pub fn close_end(&self) {
        if self.closed.swap(true, Ordering::AcqRel) { return; }
        self.instance.close(self.side, self.generation);
        if self.side == NtPipeSide::Server { crate::nt_object::namespace::release_pipe_instance(self.instance.pipe()); }
    }
}

impl Drop for NtPipeEndpoint {
    fn drop(&mut self) { self.close_end(); }
}
