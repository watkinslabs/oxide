//! Module manifest: queue owns bounded transactions; stream owns framing;
//! binding owns process/socket lifetime; worker owns asynchronous socket I/O;
//! membership decides which desktop's connection serves a process.
mod queue;
pub(crate) mod membership;
mod stream;
mod capability;
#[cfg(target_os = "oxide-kernel")]
pub(crate) mod caret;
pub use queue::{Completion, Queue, Settled, TransportError};
#[cfg(target_os = "oxide-kernel")]
mod binding;
#[cfg(target_os = "oxide-kernel")]
mod worker;
#[cfg(target_os = "oxide-kernel")]
pub use binding::{bind_service, disconnect, enqueue, submit_current,
    monitors, monitors_current, serves, wait_completion_current, set_event_handler};
#[cfg(test)]
#[path = "tests/transport.rs"]
mod tests;
#[cfg(test)]
#[path = "tests/membership.rs"]
mod membership_tests;
#[cfg(test)]
#[path = "tests/capability.rs"]
mod capability_tests;
