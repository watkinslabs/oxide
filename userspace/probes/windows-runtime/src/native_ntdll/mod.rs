//! Module manifest: Unix-side NT services. A Unix library calls NTDLL's
//! system services by name; in this process the bootstrap image exports
//! those names, ahead of the attached `ntdll.so`, and each enters the
//! kernel through the service stub of the same name in the process's NTDLL.
//! - `names`: the forwarded services.
//! - `lookup`: the NTDLL export a name resolves to, through the PEB loader list.
//! - `x86_64`/`aarch64`: the forwarders, or none.
mod lookup;
mod names;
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
