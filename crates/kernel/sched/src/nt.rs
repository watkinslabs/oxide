//! Native Windows thread priority state and its projection onto the fair class.
//!
//! Module manifest:
//! - `entity`: per-thread native priority state word.
//! - `policy`: native process priority classes.
//! - `nice`: the one native-priority → nice mapping (`13a§8`).
//! - `process`: process/thread priority requests and nice re-derivation.

extern crate alloc;

mod entity;
mod nice;
mod policy;
mod process;

pub use entity::NtSchedSnapshot;
pub use nice::{effective_priority, nice_for, nice_limit, LOW_REALTIME_PRIORITY};
pub use policy::NtPriorityClass;
#[cfg(any(target_os = "oxide-kernel", test, feature = "hosted"))]
pub use process::{apply_nt_process, apply_nt_thread, initialize_current_process};
pub use process::{initialize_new_thread, NtProcessSchedConfig,
    NtProcessSchedRequest, NtSchedError, NtThreadSchedRequest};
pub(crate) use entity::NtEntityState;
pub(crate) use nice::task_nice;
pub(crate) use process::NtProcessState;

#[cfg(test)]
#[path = "nt/tests.rs"]
mod tests;
