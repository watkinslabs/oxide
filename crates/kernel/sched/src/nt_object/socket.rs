//! Windows socket objects (the `\Device\Afd` socket server state).
//!
//! Module manifest:
//! - uapi: poll bits, event flags, families, statuses and Winsock errors.
//! - status: host errno as NTSTATUS and as Winsock error.
//! - handoff: what a service returns once its request is held or retired.
//! - state: Windows-side socket state and its readiness/event decisions.
//! - object: the socket object, its host socket and held operations.
//! - poll: system-wide `IOCTL_AFD_POLL` requests.
//! - bound: Winsock address-reuse decisions for TCP binds.
//! - tests: hosted coverage of the decisions and the poll registry.

pub mod uapi;
pub mod status;
pub mod handoff;
mod state;
mod object;
pub mod poll;
pub mod bound;

pub use state::{afd_poll_flag_to_win32, Conn, Queued, SockMessage, SockState, WinAddr};
/// The last handle to `socket` closed: pending accept and connect requests
/// are cancelled, polls naming it report it closed, and the receive, send
/// and interface-change queues end as the object goes away. # C: O(ops + N_polls)
pub fn last_handle_closed(socket: &alloc::sync::Arc<NtSocket>) {
    socket.terminate(&[Queue::AcceptRecv, Queue::Accept, Queue::Connect], CLOSE_CANCEL_STATUS);
    poll::socket_closed(socket);
    socket.terminate(&[Queue::Read, Queue::Write, Queue::IfChange], crate::nt_object::STATUS_HANDLES_CLOSED);
    socket.deferred.lock().take();
    socket.watch.lock().take();
    bound::release(&core::mem::take(&mut *socket.bound.lock()));
}

pub use object::{Attempt, NtSocket, Queue, SockAsync, SockInner, SockOp, SockQueues, CLOSE_CANCEL_STATUS};

#[cfg(test)]
#[path = "socket/tests/state.rs"]
mod state_tests;
#[cfg(test)]
#[path = "socket/tests/queue.rs"]
mod queue_tests;
#[cfg(test)]
#[path = "socket/tests/handoff.rs"]
mod handoff_tests;
