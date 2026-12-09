//! Module manifest: the registry layer of a parentless process's Windows
//! environment (`31e§5`), built inside the new process by its Unix half at
//! init, as the Unix-side loader builds it. The kernel's exec publishes the
//! host translation and the loader-owned variables; this layer follows them.
//! `block` parses, edits and encodes the UTF-16 block; `registry` applies the
//! machine, account, profile, program-files and computer-name variables over a
//! `RegistrySource`; `nt` reads the registry through the process's own NT
//! services and republishes the block in the process parameters.

#[path = "initial_environment/block.rs"]
mod block;
#[path = "initial_environment/registry.rs"]
mod registry;
#[cfg(target_arch = "x86_64")]
#[path = "initial_environment/nt.rs"]
mod nt;

pub use block::Block;
pub use registry::{add_registry, Key, RegistrySource, RegistryValue, REG_EXPAND_SZ, REG_SZ};
#[cfg(target_arch = "x86_64")]
pub use nt::{publish, PublishError};
#[cfg(all(target_arch = "x86_64", not(test)))]
pub(crate) use nt::token_user_sid;

#[cfg(test)]
#[path = "initial_environment/tests.rs"]
mod tests;
