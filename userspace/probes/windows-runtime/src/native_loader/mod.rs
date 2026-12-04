//! Module manifest: attach binds the libc thread to its NT identity; imports
//! refuses a Unix library importing an `ntdll.so` name nothing here serves;
//! publish opens a Unix library through the process dynamic loader and
//! registers its Unix-call table; helper is the kernel-entered loader
//! callback (`31y§2`); platform holds the per-arch entry and return legs.
mod attach;
pub mod imports;
mod publish;
mod helper;
#[cfg(target_arch = "x86_64")]
#[path = "x86_64.rs"]
mod platform;
#[cfg(target_arch = "aarch64")]
#[path = "aarch64.rs"]
mod platform;
pub use attach::{attach_native_thread, NativeLoaderError};
pub use helper::install;
pub use publish::{load, register_unixlib, unload, Loaded};

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
