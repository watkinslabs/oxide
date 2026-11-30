//! Reserved per-object task work and IRQ-safe publication to a process executor.

mod queue;
mod work;
pub(crate) use queue::{Deferred, Link, Linked};
pub use work::{Hooks, TaskWork};
