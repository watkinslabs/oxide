// Deferred destination for read iterators. The syscall boundary owns usercopy
// mechanics; buffered filesystems can publish cache bytes without a bounce.

extern crate alloc;
use alloc::vec;

use crate::file::File;
use crate::file_ops::FileOps;
use crate::types::{KResult, VfsError};

/// Destination whose storage need not be kernel-owned. A short copy preserves
/// the successful prefix and tells the read owner that the destination faulted.
pub trait ReadDestination {
    /// Bytes the caller can still accept. # C: O(1)
    fn remaining(&self) -> usize;

    /// Publish at most `src.len()` bytes and return the successful prefix.
    /// # C: O(src.len)
    fn copy_from(&mut self, src: &[u8]) -> usize;

    /// Publish only to resident storage. A short result asks the backend to
    /// release its locks, fault in the remainder, and retry. # C: O(src.len)
    fn copy_from_atomic(&mut self, src: &[u8]) -> usize { self.copy_from(src) }

    /// Resolve writable destination pages outside backend locks. # C: O(len / page)
    fn fault_in(&mut self, _len: usize) -> KResult<()> { Err(VfsError::Efault) }
}

/// Default destination dispatch for backends that require a kernel buffer.
/// Materialise once, then preserve a successful copyout prefix. # C: O(len)
pub fn read_destination_file<O: FileOps + ?Sized>(ops: &O, file: &File, off: u64,
    destination: &mut dyn ReadDestination, len: usize, nonblock: bool) -> KResult<usize> {
    let mut bounce = vec![0u8; len];
    let read = if nonblock {
        ops.read_nonblock_file(file, off, &mut bounce)?
    } else {
        ops.read_file(file, off, &mut bounce)?
    };
    let copied = destination.copy_from(&bounce[..read]);
    if copied == 0 && read != 0 { Err(VfsError::Efault) } else { Ok(copied) }
}
