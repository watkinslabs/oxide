//! Module manifest: insertion prefix ownership and established record updates.
#[path = "insert/prefix.rs"]
mod prefix;
#[path = "insert/record.rs"]
mod record;

pub(super) use prefix::insert_dquot;
pub(super) use record::write_existing_dquot;
