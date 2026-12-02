// Module manifest: the one EnableWindow owner.
// `enable_window/policy.rs` — the notification order around the WS_DISABLED
// edit against `EnableHost`; `enable_window/kernel.rs` — the live host and the
// calling-process entry point.
#[path = "enable_window/policy.rs"]
pub(crate) mod policy;
#[cfg(target_os = "oxide-kernel")]
#[path = "enable_window/kernel.rs"]
mod kernel;
#[cfg(target_os = "oxide-kernel")]
pub(crate) use kernel::enable_for_current;
#[cfg(test)]
#[path = "enable_window/tests/policy.rs"]
mod policy_tests;
