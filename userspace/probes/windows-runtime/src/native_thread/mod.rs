//! Libc-owned thread factory; gate owns preparation/publication ordering,
//! platform owns NT ABI transitions, native owns the real attachment provider,
//! system owns the Unix-side system-thread entries.
mod gate;
mod native;
mod platform;
mod system;
pub use native::install_factory;
pub use system::{ClientId, PsCreateSystemThread, PsTerminateSystemThread};
