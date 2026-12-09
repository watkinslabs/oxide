//! Module manifest: the Unix half of a Windows process and the machine-scope
//! programs (`31e§6`, `31x§2`). In-process: `native_loader` (Wine Unix
//! libraries, Unix-call tables, the kernel-entered loader helper),
//! `native_thread` (libc thread to NT identity), `native_gdi` (fonts and
//! rendering), `desktop_bridge` (the compositor bridge a parentless start
//! binds), `initial_environment` (the registry layer of a parentless
//! start's environment, built at init). Machine scope: `machine_setup`, `machine_tree` (administrators grant on the system folder), `profile`, `profile_list`,
//! `default_profile`, `display_driver`, `audio_endpoints`, `dll_overrides`, `service_ready`.

pub mod native_loader;
pub mod native_thread;
pub mod native_gdi;
#[cfg(target_arch = "x86_64")]
pub(crate) mod nt_registry;
pub use native_loader::{attach_native_thread, NativeLoaderError};
pub mod desktop_bridge;
pub mod initial_environment;

pub mod profile;
pub mod profile_list;
pub mod display_driver;
pub mod audio_endpoints;
pub mod dll_overrides;
pub mod default_profile;
pub mod machine_setup;
pub mod machine_tree;
pub mod service_ready;
