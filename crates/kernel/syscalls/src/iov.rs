// `import_iovec()` — the one place a `struct iovec`
// array is read out of user memory and turned into a validated segment list.
//
// Both directions share it so the READ and WRITE sides cannot drift: the write
// side used to walk the array inline with none of the importer's rules, which
// is how `pwritev` ended up without the negative-length `EINVAL`, without the
// `MAX_RW_COUNT` truncation, and — worst — validating segment `i` only after
// segment `i-1` had already been written, so a bad pointer late in the vector
// returned `EFAULT` on top of a partially completed write.
//
// The RULES live in `crate::rwf::iov_import_seg` (ungated, hosted-tested); this
// module is only the usercopy that feeds them.

#![cfg(target_os = "oxide-kernel")]

use alloc::vec::Vec;
use core::ops::Deref;
use syscall::errno::Errno;

use crate::rwf::{iov_import_seg, IovSeg, UIO_MAXIOV};
use crate::userbuf::{validate_user_buf, validate_user_buf_writable};
use crate::user_mem as um;

/// Bytes per `struct iovec` (`void *iov_base; size_t iov_len;`) on both
/// 64-bit targets, and the alignment the ABI guarantees.
const IOVEC_SIZE: u64  = 16;
const IOVEC_ALIGN: u64 = 8;
/// Offset of `iov_len` inside `struct iovec`.
const IOVEC_LEN_OFF: u64 = 8;

/// Direction the imported segments will be used in: a destination vector must
/// be provably WRITABLE, a source vector only readable.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum IovDir { Dest, Source }

const INLINE_IOVS: usize = 8;

/// Imported iovec metadata. Ordinary vectors stay inline; larger arrays spill
/// once while preserving the same slice surface for existing callers.
pub struct ImportedIov {
    inline: [(u64, usize); INLINE_IOVS],
    len: usize,
    spill: Vec<(u64, usize)>,
    total: usize,
    consumed: usize,
}

impl ImportedIov {
    /// Empty imported vector. # C: O(1)
    fn new() -> Self {
        Self { inline: [(0, 0); INLINE_IOVS], len: 0, spill: Vec::new(), total: 0, consumed: 0 }
    }

    /// Append one validated segment, spilling only after the inline capacity.
    /// # C: amortized O(1)
    fn push(&mut self, range: (u64, usize)) {
        if self.spill.is_empty() && self.len < INLINE_IOVS {
            self.inline[self.len] = range;
            self.len += 1;
        } else {
            if self.spill.is_empty() {
                self.spill.reserve(self.len + 1);
                self.spill.extend_from_slice(&self.inline[..self.len]);
            }
            self.spill.push(range);
            self.len += 1;
        }
        self.total += range.1;
    }

    /// Materialise metadata for an owner that must retain it asynchronously.
    /// # C: O(iovcnt)
    pub fn into_vec(self) -> Vec<(u64, usize)> {
        if self.spill.is_empty() { self.inline[..self.len].to_vec() } else { self.spill }
    }
}

impl Deref for ImportedIov {
    type Target = [(u64, usize)];
    fn deref(&self) -> &Self::Target {
        if self.spill.is_empty() { &self.inline[..self.len] } else { &self.spill }
    }
}

impl vfs::WriteSource for ImportedIov {
    fn remaining(&self) -> usize { self.total - self.consumed }

    fn copy_prefix(&self, len: usize) -> vfs::KResult<Vec<Vec<u8>>> {
        if len > self.remaining() { return Err(vfs::VfsError::Einval); }
        let mut skip = self.consumed;
        let mut left = len;
        let mut out = Vec::new();
        for &(base, seg_len) in self.iter() {
            if skip >= seg_len { skip -= seg_len; continue; }
            let start = skip;
            skip = 0;
            let take = core::cmp::min(left, seg_len - start);
            if take != 0 {
                // The copy fills the record; it is never zeroed first.
                let bytes = uaccess::copy_from_user_vec(base + start as u64, take).map_err(|e|
                    if e == syscall::errno::Errno::Enomem { vfs::VfsError::Enomem } else { vfs::VfsError::Efault })?;
                out.push(bytes);
                left -= take;
            }
            if left == 0 { break; }
        }
        Ok(out)
    }

    fn copy_into(&self, dst: &mut [u8]) -> vfs::KResult<usize> {
        if dst.len() > self.remaining() { return Err(vfs::VfsError::Einval); }
        let mut skip = self.consumed;
        let mut done = 0;
        for &(base, seg_len) in self.iter() {
            if skip >= seg_len { skip -= seg_len; continue; }
            let start = skip;
            skip = 0;
            let take = core::cmp::min(dst.len() - done, seg_len - start);
            let copied = uaccess::copy_from_user_atomic(&mut dst[done..done + take], base + start as u64);
            done += copied;
            if copied != take || done == dst.len() { break; }
        }
        Ok(done)
    }

    fn fault_in(&self, len: usize) -> vfs::KResult<()> {
        if len > self.remaining() { return Err(vfs::VfsError::Einval); }
        let mut skip = self.consumed;
        let mut left = len;
        for &(base, seg_len) in self.iter() {
            if skip >= seg_len { skip -= seg_len; continue; }
            let start = skip;
            skip = 0;
            let take = core::cmp::min(left, seg_len - start);
            fault_in_user_readable(base + start as u64, take)?;
            left -= take;
            if left == 0 { break; }
        }
        Ok(())
    }

    fn advance(&mut self, len: usize) {
        debug_assert!(len <= self.remaining());
        self.consumed += len;
    }
}

/// Touch one byte on every source page through ordinary faultable uaccess.
/// Called only after the atomic backend copy released its locks. # C: O(pages)
pub(crate) fn fault_in_user_readable(base: u64, len: usize) -> vfs::KResult<()> {
    if len == 0 { return Ok(()); }
    let end = base.checked_add(len as u64).ok_or(vfs::VfsError::Efault)?;
    let mut at = base;
    let mut byte = [0u8; 1];
    loop {
        uaccess::copy_from_user(&mut byte, at).map_err(|_| vfs::VfsError::Efault)?;
        let next = (at | (hal::PAGE_SIZE_BYTES - 1)).saturating_add(1);
        if next >= end { break; }
        at = next;
    }
    Ok(())
}

/// `import_iovec()`: validate the iovec array itself, then every segment, in
/// full, BEFORE any I/O happens. Returns the accepted `(base, len)` list.
///
/// `iovcnt == 0` is a legal zero-length operation returning an empty list, not
/// an error; `iovcnt > UIO_MAXIOV` is `EINVAL`. # C: O(iovcnt)
pub fn import_iovec(iov: u64, iovcnt: u64, dir: IovDir) -> Result<ImportedIov, i64> {
    let mut out = ImportedIov::new();
    if iovcnt > UIO_MAXIOV { return Err(-(Errno::Einval.as_i32() as i64)); }
    if iovcnt == 0 { return Ok(out); }
    let array_bytes = iovcnt.checked_mul(IOVEC_SIZE).ok_or(-(Errno::Efault.as_i32() as i64))?;
    validate_user_buf(iov, array_bytes, IOVEC_ALIGN)?;
    let mut total: u64 = 0;
    for i in 0..iovcnt {
        let iov_i = iov + i * IOVEC_SIZE;
        let base = um::get_u64(iov_i).map_err(|_| -(Errno::Efault.as_i32() as i64))?;
        let len  = um::get_u64(iov_i + IOVEC_LEN_OFF).map_err(|_| -(Errno::Efault.as_i32() as i64))?;
        let take = match iov_import_seg(len, total) {
            Ok(IovSeg::Skip)    => continue,
            Ok(IovSeg::Stop)    => break,
            Ok(IovSeg::Take(n)) => n,
            Err(e)              => return Err(-(e.as_i32() as i64)),
        };
        // The FULL declared segment is validated, not just the accepted prefix:
        // Linux's `iovec_from_user` faults on the whole entry.
        match dir {
            IovDir::Dest   => validate_user_buf_writable(base, len, 1)?,
            IovDir::Source => validate_user_buf(base, len, 1)?,
        }
        total += take;
        out.push((base, take as usize));
    }
    Ok(out)
}
