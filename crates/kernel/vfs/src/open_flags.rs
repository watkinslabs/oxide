// Module manifest: architecture encoding and shared typed open-flag vocabulary.
#[cfg(target_arch = "aarch64")]
#[path = "open_flags/aarch64.rs"]
mod arch;
#[cfg(not(target_arch = "aarch64"))]
#[path = "open_flags/x86_64.rs"]
mod arch;
mod bits;
pub use bits::{OpenFlags, __O_SYNC, __O_TMPFILE};
