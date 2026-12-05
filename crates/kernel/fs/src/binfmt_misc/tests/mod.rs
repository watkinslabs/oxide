//! Module manifest: binfmt_misc hosted tests.
//! - `parse`: registration grammar and command parsing.
//! - `search`: exec-time matching, ordering, namespace fallback.
//! - `fs`: the filesystem's inodes, listing, and control-file writes.

mod parse;
mod search;
mod fs;
