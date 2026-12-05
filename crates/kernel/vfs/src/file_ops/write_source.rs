// Deferred-copy source for write iterators. The VFS owns consumption shape;
// the syscall boundary owns validation and usercopy mechanics.

extern crate alloc;
use alloc::vec::Vec;

use crate::file::File;
use crate::file_ops::FileOps;
use crate::types::KResult;

/// Imported bytes whose storage need not be materialised until a backend reads
/// them. `copy_prefix` does not consume; `advance` commits backend progress.
pub trait WriteSource {
    /// Bytes not yet consumed. # C: O(1)
    fn remaining(&self) -> usize;

    /// Copy exactly the next `len` bytes while retaining segment boundaries.
    /// # C: O(len)
    fn copy_prefix(&self, len: usize) -> KResult<Vec<Vec<u8>>>;

    /// Commit `len` bytes of successful backend progress. # C: O(1)
    fn advance(&mut self, len: usize);
}

/// Default deferred-source dispatch: materialise once, call the established
/// vectored backend once, then commit only the bytes it accepted. # C: O(len)
pub fn write_source_file<O: FileOps + ?Sized>(ops: &O, file: &File, off: u64,
    source: &mut dyn WriteSource, len: usize, nonblock: bool) -> KResult<usize> {
    let owned = source.copy_prefix(len)?;
    let bufs: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
    let done = ops.write_iter_file(file, off, &bufs, nonblock)?;
    source.advance(done);
    Ok(done)
}
