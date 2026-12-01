//! Module manifest for ext4 directory record parsing, lookup, mutation and file types.

mod dtype;
mod edit;
mod lookup;
mod record;

pub use dtype::{dirent_dtype, DT_BLK, DT_CHR, DT_DIR, DT_FIFO, DT_LNK, DT_REG, DT_SOCK, DT_UNKNOWN};
pub(crate) use dtype::dirent_dt;
pub use edit::{insert, remove, remove_matching, replace_matching};
pub(crate) use edit::insert_matching;
pub use lookup::{lookup, lookup_bytes, lookup_matching};
pub use record::{entry_actual_len, iter_active, next_entry, DirEntry, DirError};

#[cfg(test)]
#[path = "dir/tests/records.rs"]
mod tests;
