//! Module manifest: codec owns WINDOWPLACEMENT; policy owns Get/SetWindowPlacement
//! and SetInternalWindowPos; kernel binds the window record, the show owner and
//! the position transaction.
#[path = "placement/codec.rs"]
mod codec;
#[path = "placement/policy.rs"]
mod policy;
pub(crate) use codec::Context;
#[cfg(target_os = "oxide-kernel")]
#[path = "placement/kernel.rs"]
mod kernel;
#[cfg(target_os = "oxide-kernel")]
pub(crate) use kernel::{set, get, record, apply_internal};
#[cfg(test)]
#[path = "tests/placement.rs"]
mod tests;
