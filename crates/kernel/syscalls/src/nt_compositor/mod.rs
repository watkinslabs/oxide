//! Module manifest: queue owns bounded transactions and the one admission
//! path that waits for room; stream owns framing;
//! binding owns process/socket lifetime; worker owns asynchronous socket I/O;
//! membership owns the connections per desktop: which one serves a process and
//! when a desktop's last detach retires it.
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
pub use binding::{bind_service, disconnect, enqueue, submit_current, withdraw_frames_current,
    monitors, monitors_current, keyboard_layouts_current, wait_completion_current, set_event_handler, Source};
#[cfg(test)]
#[path = "tests/transport.rs"]
mod tests;
#[cfg(test)]
#[path = "tests/membership.rs"]
mod membership_tests;
#[cfg(test)]
#[path = "tests/capability.rs"]
mod capability_tests;
#[cfg(test)]
#[path = "tests/admission.rs"]
mod admission_tests;
