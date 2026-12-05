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

    /// Copy a resident prefix directly into backend-owned storage. A short
    /// result means user memory faulted; the backend must release its locks
    /// before calling `fault_in` and retrying the uncopied range. # C: O(len)
    fn copy_into(&self, dst: &mut [u8]) -> KResult<usize> {
        let owned = self.copy_prefix(dst.len())?;
        let mut done = 0;
        for bytes in owned {
            let take = core::cmp::min(bytes.len(), dst.len() - done);
            dst[done..done + take].copy_from_slice(&bytes[..take]);
            done += take;
            if done == dst.len() { break; }
        }
        Ok(done)
    }

    /// Resolve readable user pages without backend page/filesystem locks.
    /// Kernel-owned sources are already resident. # C: O(len / page)
    fn fault_in(&self, _len: usize) -> KResult<()> { Ok(()) }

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
