// The table bound as `i_fop` when a filesystem installs none.

extern crate alloc;
use alloc::sync::Arc;
use super::FileOps;

/// The "no f_op installed" default vtable (Linux `def_blk_fops`-less inode):
/// every method takes its trait default. Bound as `i_fop` on inodes whose data
/// path is the generic `S_IFMT` behaviour (directories with only `i_op->lookup`,
/// metadata-only pseudo nodes). # C: O(1)
pub struct DefaultFileOps;
impl FileOps for DefaultFileOps {}

static DEFAULT_FILE_OPS: DefaultFileOps = DefaultFileOps;

/// Immortal default table for static operation references. # C: O(1)
pub fn default_file_ops_ref() -> crate::OperationRef<dyn FileOps> {
    crate::OperationRef::static_ref(&DEFAULT_FILE_OPS)
}

/// Immortal default table as a direct reference. # C: O(1)
pub fn default_file_ops_static() -> &'static dyn FileOps { &DEFAULT_FILE_OPS }

/// Dynamically owned default vtable for compatibility with dynamic-table APIs.
/// Prefer [`default_file_ops_ref`] on inode construction paths. # C: O(1)
pub fn default_file_ops() -> Arc<dyn FileOps> { Arc::new(DefaultFileOps) }
