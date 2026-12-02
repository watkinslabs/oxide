//! What this filesystem publishes into `/sys/fs`, in terms that tree does not
//! have to know about.
//!
//! An entry is a name, a permission and something that renders bytes when it
//! is read. The tree hosting it owns the directory, the inode and the read
//! plumbing; the filesystem owns the value. Describing an entry as data keeps
//! that split honest — this crate never names a `/sys` type, and `/sys` never
//! names one of this crate's.
//!
//! Every renderer here reads the LIVE mount. An attribute answering from bytes
//! captured at mount would report the state at mount forever, and nothing in a
//! reader could tell the difference.
//!
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use vfs::KResult;

/// Renders an entry's current bytes.
pub type ShowFn = Arc<dyn Fn() -> KResult<Vec<u8>> + Send + Sync>;

/// Consumes a write to an entry, returning the count accepted.
pub type StoreFn = Arc<dyn Fn(&[u8]) -> KResult<usize> + Send + Sync>;

/// Permission of a report — everything a reader may look at, and nothing more.
pub const RO: u16 = 0o444;

/// Permission of a control: readable, and writable by the owner.
pub const RW: u16 = 0o644;

/// Permission of a write-only control.
pub const WO: u16 = 0o200;

/// One entry to publish, relative to the filesystem's own directory.
pub struct Attr {
    /// Directory under the filesystem's own, empty for a direct child.
    pub dir:  String,
    pub name: &'static str,
    pub mode: u16,
    pub show: ShowFn,
    /// `None` for a report; reports refuse writes.
    pub store: Option<StoreFn>,
}

impl Attr {
    /// A read-only entry. # C: O(1)
    pub fn ro(dir: &str, name: &'static str, show: ShowFn) -> Attr {
        Attr { dir: dir.to_string(), name, mode: RO, show, store: None }
    }

    /// A readable control. # C: O(1)
    pub fn rw(dir: &str, name: &'static str, show: ShowFn, store: StoreFn) -> Attr {
        Attr { dir: dir.to_string(), name, mode: RW, show, store: Some(store) }
    }

    /// A write-only control. # C: O(1)
    pub fn wo(dir: &str, name: &'static str, store: StoreFn) -> Attr {
        Attr { dir: dir.to_string(), name, mode: WO, show: Arc::new(|| Ok(Vec::new())),
               store: Some(store) }
    }
}

/// One decimal number and a newline — the shape a sysfs scalar takes.
/// # C: O(1)
pub fn line_u64(v: u64) -> Vec<u8> { format!("{v}\n").into_bytes() }

/// A string and a newline. # C: O(len)
pub fn line_str(s: &str) -> Vec<u8> { format!("{s}\n").into_bytes() }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scalar_is_one_decimal_line() {
        assert_eq!(line_u64(0), b"0\n");
        assert_eq!(line_u64(4096), b"4096\n");
    }

    #[test]
    fn a_word_is_one_line() { assert_eq!(line_str("supported"), b"supported\n"); }
}
