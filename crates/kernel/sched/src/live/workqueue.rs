//! Per-CPU process-context work pools and their worker threads.
mod incoming;
mod pool;
mod queue;
mod workers;
#[cfg(test)]
mod tests;

pub use pool::{completed_on, dropped_on, pending_on, queue_work, queue_work_on, WorkFn, WORK_CAPACITY};
pub(crate) use pool::{evacuate_offline, offline_quiescent};
pub use queue::{OneShotWork, StaticWork};
#[cfg(any(test, feature = "hosted"))]
pub use pool::drain_hosted;
#[cfg(target_os = "oxide-kernel")]
pub use workers::spawn_kworkers;
