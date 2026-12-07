//! Native NT named pipes.
//!
//! Module manifest:
//! - uapi: status, state, sharing and disposition values.
//! - config: creation parameters and create-time admission.
//! - io: pending operations and their results.
//! - message: per-end message queues and read/write accounting.
//! - instance: one server instance and its connection state machine.
//! - named: the named pipe shared by its instances.
//! - endpoint: one handle object's view of an instance end.
//! - tests: hosted coverage of the state machine, many clients included.

mod config;
mod endpoint;
mod instance;
mod io;
mod message;
mod named;
pub mod uapi;

pub use config::NtPipeConfig;
pub use endpoint::NtPipeEndpoint;
pub use instance::{NtPipeInstance, NtPipeLocalInfo, NtPipePeek, NtPipeSide};
pub use io::{IoIssuer, Issued, PipeCompletion, PipeOp, PipeResult, Retirement as NtPipeRetirement};
pub(super) use io::Retired;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))] pub(super) use io::wait_retired_on;
pub use named::{NtPipe, NtPipeWait};

#[cfg(test)]
#[path = "pipe/tests/connection.rs"]
mod connection_tests;
#[cfg(test)]
#[path = "pipe/tests/messages.rs"]
mod message_tests;
#[cfg(test)]
#[path = "pipe/tests/concurrency.rs"]
mod concurrency_tests;
