//! Console driver: the `\Device\ConDrv` object family a console host and
//! its client processes share.
//!
//! Module manifest:
//! - uapi: control codes, console markers and device-information values.
//! - session: one server/console link, its host request queue and the
//!   completion handoff to blocked clients.
//! - objects: handle-level server, console and screen-buffer objects whose
//!   last reference drives teardown; the handle payload enum.
//! - tests: queue order, completion, teardown and reply-shape coverage.

mod objects;
mod session;
pub mod uapi;

pub use objects::{ConDrvConsole, ConDrvObject, ConDrvScreenBuffer, ConDrvServer};
pub use session::{bind_pid_target, process_list_reply, ConDrvCompletion, ConDrvHostReply, ConDrvNext, ConDrvSession, ConDrvSubmit};
pub use session::{STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL, STATUS_CANCELLED,
    STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_PENDING, STATUS_SUCCESS};

/// Object-namespace path of the console device.
pub const CONDRV_DEVICE: &str = "\\Device\\ConDrv";

#[cfg(test)]
#[path = "condrv/tests/mod.rs"]
mod tests;
