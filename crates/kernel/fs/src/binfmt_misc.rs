//! Module manifest: Linux binfmt_misc, miscellaneous-binary handlers.
//! - `uapi`: registration limits, handler flag bits, file modes.
//! - `entry`: one handler, the registration grammar, the entry status text.
//! - `instance`: per-user-namespace handler list, enable switch, exec search.
//! - `fs_impl`: the filesystem (status/register/<handler>) and its keyed mount.

pub mod uapi;
pub mod entry;
pub mod instance;
mod fs_impl;

pub use entry::{parse_command, parse_register, Command, Entry, Match, Parsed};
pub use fs_impl::{entry_command, register, set_interp_opener, status_command, BinfmtMiscContextOps,
    BinfmtMiscFs, InterpOpener, BINFMT_MISC_MAGIC, BINFMT_REGISTER, BINFMT_STATUS};
pub use instance::{current_for_exec, for_exec, get_or_create, initial, owned_by, Instance};

#[cfg(test)]
#[path = "binfmt_misc/tests/mod.rs"]
mod tests;
