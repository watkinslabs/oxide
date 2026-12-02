//! Reserved per-object task work and IRQ-safe publication to a process executor.

mod drain;
mod queue;
mod work;
pub(crate) use queue::{Deferred, Link, Linked};
pub use drain::drain_delayed_cleanup;
pub use work::{Hooks, TaskWork};
