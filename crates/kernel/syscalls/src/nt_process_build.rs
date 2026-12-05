//! Module manifest: the one owner that builds a Windows process (`31e§2`).
//! Every start, `execve(2)` of a PE, NtCreateUserProcess and the desktop
//! process, prepares its image here and maps it through the one image-view
//! path. `runtime` is the process's runtime record (system layout or
//! inherited); `prepare` the unpublished image; `exec` the in-place commit
//! of the exec door; `child` the new-task build; `start` the inputs a
//! parentless start takes from the NT side.
#![cfg(all(target_os = "oxide-kernel", target_arch = "x86_64"))]

#[path = "nt_process_build/runtime.rs"]
pub(crate) mod runtime;
#[path = "nt_process_build/prepare.rs"]
pub(crate) mod prepare;
#[path = "nt_process_build/exec.rs"]
pub(crate) mod exec;
#[path = "nt_process_build/child.rs"]
pub(crate) mod child;
#[path = "nt_process_build/start.rs"]
mod start;
