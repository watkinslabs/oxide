//! Module manifest for saving and restoring local interrupt masks.

#[cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]
#[path = "local_irq/x86.rs"]
mod platform;
#[cfg(all(target_os = "oxide-kernel", target_arch = "aarch64"))]
#[path = "local_irq/arm.rs"]
mod platform;
#[cfg(not(target_os = "oxide-kernel"))]
#[path = "local_irq/hosted.rs"]
mod platform;

pub use platform::{restore, save_disable};
