//! Cancellation scope of one pending NT I/O operation, shared by every
//! object family that holds operations past the issuing service: named
//! pipes, driver-host IRPs, directory and registry watches; and the
//! cancellations the object server makes on its own: a thread's operations
//! when it ends, a process's port-bound operations when it closes its last
//! handle to an object other processes keep, every operation of an ending
//! process.

use alloc::sync::{Arc, Weak};
use super::NtObject;

/// `STATUS_HANDLES_CLOSED`: the owning object's final handle was removed.
pub const STATUS_HANDLES_CLOSED: u32 = 0x8000_000a;
/// `STATUS_CANCELLED`: the status a cancelled operation completes with.
pub const STATUS_CANCELLED: u32 = 0xc000_0120;

/// Identity used by cancellation: issuing process, issuing thread, the
/// caller's IO_STATUS_BLOCK address, whether the operation reports only
/// through a completion port (a port-bound object, a completion value, no
/// event), and whether its issuer blocks until it retires.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct IoOwner { pub pid: u32, pub tid: u32, pub io_status: u64, pub port_bound: bool, pub blocking: bool }

impl IoOwner {
    /// The owner of an operation `cur` issues on `object`; the object is
    /// recorded among the process's objects with I/O. # C: O(N_objects)
    pub fn issued(cur: &crate::Task, object: &Arc<NtObject>, io_status: u64, apc_context: u64, event: u64) -> Self {
        cur.thread_group.note_nt_io(object);
        let port_bound = object.file_completion().is_some() && apc_context != 0 && event == 0;
        Self { pid: cur.thread_group.leader_pid().tid, tid: cur.tid, io_status, port_bound, blocking: false }
    }
}

/// Which operations a cancel request retires.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum IoCancel {
    /// `NtCancelIoFile`: every operation the calling thread issued.
    Thread { pid: u32, tid: u32 },
    /// `NtCancelIoFileEx`: operations of the process, one status block or all.
    Process { pid: u32, io_status: Option<u64> },
    /// Thread `tid` ended: its operations that do not report only through
    /// a completion port.
    ThreadExit { pid: u32, tid: u32 },
    /// Process `pid` closed its last handle to an object other processes
    /// keep: its operations that report only through a completion port.
    PortClose { pid: u32 },
    /// `NtCancelSynchronousIoFile`: the operations thread `tid` of process
    /// `pid` blocks on, one status block or all.
    Blocking { pid: u32, tid: u32, io_status: Option<u64> },
}

impl IoCancel {
    /// Whether an operation issued by `owner` is in this scope. # C: O(1)
    pub const fn matches(&self, owner: IoOwner) -> bool {
        match *self {
            Self::Thread { pid, tid } => owner.pid == pid && owner.tid == tid,
            Self::Process { pid, io_status: None } => owner.pid == pid,
            Self::Process { pid, io_status: Some(io) } => owner.pid == pid && owner.io_status == io,
            Self::ThreadExit { pid, tid } => owner.pid == pid && owner.tid == tid && !owner.port_bound,
            Self::PortClose { pid } => owner.pid == pid && owner.port_bound,
            Self::Blocking { pid, tid, io_status } => owner.pid == pid && owner.tid == tid && owner.blocking
                && match io_status { Some(io) => owner.io_status == io, None => true },
        }
    }
}

impl NtObject {
    /// Cancel this object's pending operations in `scope`, whatever family
    /// holds them; true when any matched. # C: O(N_ops)
    pub fn cancel_io(self: &Arc<Self>, scope: IoCancel) -> bool {
        let mut any = self.pipe_endpoint().is_some_and(|endpoint| endpoint.cancel(scope));
        any |= self.mailslot_end().is_some_and(|end| end.cancel(scope));
        if self.device_file().is_some() { any |= !super::driver::NtDeviceManager::cancel(self, scope).is_empty(); }
        any |= self.cancel_dir_watches(scope, STATUS_CANCELLED);
        if let Some(key) = self.registry_key() { any |= key.cancel(scope, STATUS_CANCELLED); }
        if let Some(socket) = self.socket() {
            any |= socket.cancel(scope, STATUS_CANCELLED);
            any |= super::socket::poll::cancel(socket, scope, STATUS_CANCELLED);
        }
        any
    }
}

/// An NT thread ended (either exit path): abandon the mutants it owns and
/// cancel its operations that do not report only through a completion
/// port. # C: O(N_owned + N_objects × N_ops)
pub fn thread_exited(task: &crate::Task) {
    super::abandon_owned_mutants(task.tid as u64);
    task.thread_group.cancel_nt_io(IoCancel::ThreadExit { pid: task.thread_group.leader_pid().tid, tid: task.tid });
}

/// Cancel `scope` on every object of `objects` still alive; true when any
/// operation matched. # C: O(N_objects × N_ops)
pub fn cancel_all(objects: &[Weak<NtObject>], scope: IoCancel) -> bool {
    let mut any = false;
    for object in objects.iter().filter_map(Weak::upgrade) { any |= object.cancel_io(scope); }
    any
}

#[cfg(test)]
#[path = "io_cancel_tests.rs"]
mod tests;
