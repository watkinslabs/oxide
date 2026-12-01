//! Module manifest: `kernel` unmaps an attachment fragment with page tables
//! (munmap(2) semantics); `hosted` has only the VMA tree.
#[cfg(target_os = "oxide-kernel")]
#[path = "unmap/kernel.rs"]
mod platform;
#[cfg(not(target_os = "oxide-kernel"))]
#[path = "unmap/hosted.rs"]
mod platform;
pub(super) use platform::unmap;
