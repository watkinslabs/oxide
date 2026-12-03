// Module manifest: the calling task's descriptor table, selected at the
// module boundary (`07§5`).
//   kernel — the running task's table and RLIMIT_NOFILE
//   hosted — a table a hosted test installs

#[cfg(target_os = "oxide-kernel")]
#[path = "fdenv/kernel.rs"]
mod imp;
#[cfg(not(target_os = "oxide-kernel"))]
#[path = "fdenv/hosted.rs"]
mod imp;

pub(crate) use imp::current;
#[cfg(not(target_os = "oxide-kernel"))]
pub use imp::set_current_for_tests;
