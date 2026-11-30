//! Per-task callback admission, notification and owner-thread dispatch.

mod owner;

pub use owner::{add, close, pending, run, Callback, TaskWork};
pub(crate) use owner::Queue;
