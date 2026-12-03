//! One handle object's view of a pipe instance end.
//!
//! Duplicated handles share the endpoint; its final drop closes the end.
//! Dropping a server endpoint also retires the instance, unpublishing the
//! pipe name with its last instance.

use alloc::{sync::Arc, vec::Vec};

use super::instance::{NtPipeInstance, NtPipeLocalInfo, NtPipePeek, NtPipeSide};
use super::io::{Issued, PipeOp};
use super::super::IoCancel;
use super::named::NtPipe;
use super::uapi::{FILE_SYNCHRONOUS_IO, STATUS_ILLEGAL_FUNCTION, STATUS_NOT_SUPPORTED};

pub struct NtPipeEndpoint {
    instance: Arc<NtPipeInstance>,
    side: NtPipeSide,
    generation: u64,
    options: u32,
}

impl NtPipeEndpoint {
    /// The server end of a freshly started instance.
    pub fn server(instance: Arc<NtPipeInstance>, options: u32) -> Self {
        Self { instance, side: NtPipeSide::Server, generation: 0, options }
    }

    /// Open a client end on the oldest listening instance of `pipe`.
    /// # C: O(listeners)
    pub fn connect(pipe: &NtPipe, access: u32, options: u32) -> Result<Self, u32> {
        let (instance, generation) = pipe.connect(access)?;
        Ok(Self { instance, side: NtPipeSide::Client, generation, options })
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

    pub fn peek(&self, capacity: usize) -> Result<NtPipePeek, u32> { self.instance.peek(self.side, self.generation, capacity) }
    pub fn modes(&self) -> Result<[u32; 2], u32> { self.instance.modes(self.side, self.generation) }
    pub fn set_modes(&self, read_mode: u32, completion_mode: u32) -> u32 {
        self.instance.set_modes(self.side, self.generation, read_mode, completion_mode)
    }
    pub fn local_information(&self) -> Result<NtPipeLocalInfo, u32> { self.instance.local_information(self.side, self.generation) }

    /// Block until `done` holds after an operation through this end retired.
    /// Only a fatal signal ends the wait early; returns whether `done` held.
    /// # Sleeps: yes
    #[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
    pub unsafe fn wait_retired(&self, done: impl FnMut() -> bool) -> bool {
        // SAFETY: the caller is a native NT service in process context holding
        // no pipe lock; retirement wakes the instance wait list after unlock.
        let outcome = unsafe { crate::live::wait_event(&self.instance.waiters, crate::WaitState::Killable, 0, || 0, done) };
        matches!(outcome, crate::WaitOutcome::Ready)
    }
}

impl Drop for NtPipeEndpoint {
    fn drop(&mut self) {
        self.instance.close(self.side, self.generation);
        if self.side == NtPipeSide::Server { crate::nt_object::namespace::release_pipe_instance(self.instance.pipe()); }
    }
}
