//! Module manifest: the Unix side of NTDLL. A Unix library calls NTDLL's
//! system services and helpers by name; in this process the bootstrap image
//! exports those names, ahead of the attached `ntdll.so`: services enter the
//! kernel through the NTDLL stub of the same name, helpers are implemented
//! here, and a library importing a name nothing serves is refused at load.
//! - `names`: the forwarded services and exports.
//! - `imports`: who serves each `ntdll.so` name a Unix library imports.
//! - `lookup`: the NTDLL export a name resolves to, through the PEB loader list.
//! - `callback`: Unix-side `KeUserModeCallback`.
//! - `casing`: Unix-side `ntdll_wcsicmp` (x86-64, over the forwarded casing).
//! - `x86_64`/`aarch64`: the forwarders, or none.
mod lookup;
mod names;
pub mod imports;
mod callback;
pub use callback::KeUserModeCallback;
#[cfg(target_arch = "x86_64")]
mod casing;
#[cfg(target_arch = "x86_64")]
pub use casing::ntdll_wcsicmp;
#[cfg(target_arch = "x86_64")]
mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use x86_64::set_peb;
#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use aarch64::set_peb;

#[cfg(test)]
mod tests;
