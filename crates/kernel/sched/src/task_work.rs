//! Per-task callback admission, notification and owner-thread dispatch.

mod owner;

pub use owner::{add, add_current, close, pending, run, Callback, TaskWork};
pub(crate) use owner::Queue;
#[cfg(any(target_os = "oxide-kernel", feature = "hosted", test))]
pub use owner::install_mount_cleanup;
