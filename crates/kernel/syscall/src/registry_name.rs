//! Module manifest: registry key, value and class names as the object server
//! keeps them, any sequence of UTF-16 units, unpaired surrogates included.
//! `text.rs` — `Name`/`NameStr`, the lossless WTF-8 form both registry wire
//! codecs and the database carry; `fold.rs` — the per-unit lower-case map
//! names compare and sort by.

mod text;
mod fold;
pub use text::{Name, NameStr, Units};
pub use fold::{fold_unit, FOLD_TABLE_FNV1A};

#[cfg(test)]
#[path = "registry_name/tests.rs"]
mod tests;
