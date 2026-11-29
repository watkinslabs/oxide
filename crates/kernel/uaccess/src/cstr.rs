//! Bounded user-string import. Every load goes through an exception-table
//! primitive. A short read succeeds if its readable prefix contains NUL.
//! Both owned and caller-buffer forms use the same page and length bounds.

use alloc::{borrow::Cow, vec::Vec};

use hal::{PAGE_SIZE_BYTES, USER_VA_END};
use syscall::errno::Errno;

use crate::copy::raw_copy_from_user;

/// `strncpy_from_user`: copy a NUL-terminated C string out of the current
/// address space starting at `base`, into an owned `Vec` (NUL excluded).
///
///   * first `0` byte inside `count` → `Ok(bytes_before_nul)`;
///   * `count` bytes with no NUL → `Ok(count bytes)`, the caller's own bound
///     reached and reported by the LENGTH of the result, not by an error;
///   * a read that faults, or a walk that reaches `USER_VA_END` with bytes of
///     `count` still owed → `Efault`.
///
/// `base == 0` is `Efault`: the range check inside the copy rejects a null
/// pointer with a non-zero length, so no caller has to test for it first.
/// # C: O(count)
pub fn strncpy_from_user(base: u64, count: u64) -> Result<Vec<u8>, Errno> {
    scan_cstr(base, count, read_chunk)
}

const WORD: usize = size_of::<u64>();

fn read_chunk(dst: &mut [u8], src: u64) -> usize {
    if dst.len() == WORD && src.is_multiple_of(WORD as u64) {
        if let Ok(word) = crate::get_user_u64(src) {
            dst.copy_from_slice(&word.to_ne_bytes());
            return 0;
        }
    }
    // SAFETY: the raw reader checks the user range and recovers partial reads;
    // dst is kernel-owned and writable for exactly the requested length.
    unsafe { raw_copy_from_user(dst.as_mut_ptr(), src, dst.len()) }
}

/// Copy a bounded prefix, including NUL when present. # C: O(bytes read)
pub fn strncpy_from_user_into(dst: &mut [u8], base: u64) -> Result<usize, Errno> {
    scan_prefix(dst, base, &mut read_chunk)
}

fn scan_prefix(dst: &mut [u8], base: u64, copy: &mut impl FnMut(&mut [u8], u64) -> usize) -> Result<usize, Errno> {
    if base >= USER_VA_END { return Err(Errno::Efault); }
    let mut done = 0;
    while done < dst.len() {
        let cur = base + done as u64;
        if cur >= USER_VA_END { return Err(Errno::Efault); }
        let page_left = PAGE_SIZE_BYTES - (cur & (PAGE_SIZE_BYTES - 1));
        let size = (dst.len() - done).min(page_left as usize).min((USER_VA_END - cur) as usize);
        let page = &mut dst[done..done + size];
        for (i, chunk) in page.chunks_mut(WORD).enumerate() {
            let offset = i * WORD;
            let left = copy(chunk, cur + offset as u64);
            let got = chunk.len().saturating_sub(left);
            if let Some(nul) = first_zero(&chunk[..got]) { return Ok(done + offset + nul); }
            if left != 0 { return Err(Errno::Efault); }
        }
        done += size;
    }
    Ok(done)
}

fn first_zero(bytes: &[u8]) -> Option<usize> {
    let Ok(full) = bytes.try_into() else { return bytes.iter().position(|&b| b == 0); };
    let word = u64::from_le_bytes(full);
    const ONES: u64 = u64::from_le_bytes([1; WORD]);
    const HIGH_BITS: u64 = ONES << 7;
    // The least significant marked byte is the first zero. Borrow propagation
    // can mark a later byte, which does not affect the trailing-zero index.
    let zeros = word.wrapping_sub(ONES) & !word & HIGH_BITS;
    (zeros != 0).then(|| zeros.trailing_zeros() as usize / u8::BITS as usize)
}

/// `strndup_user`: [`strncpy_from_user`] plus the length VERDICT its callers
/// share — a string that fills `n` without terminating is `Enametoolong`, never
/// a silent `n`-byte prefix that resolves to something else. Kept separate
/// because the truncating form is the one a caller applying its own over-long
/// rule needs, and collapsing the two would force one of them to lie.
/// # C: O(n)
pub fn strndup_user(base: u64, n: u64) -> Result<Vec<u8>, Errno> {
    strndup_verdict(strncpy_from_user(base, n)?, n)
}

/// The verdict itself, over an already-read string, so it is drivable from a
/// hosted test against a fake address space rather than only through real user
/// memory. A result that reached the caller's own bound did not terminate.
/// # C: O(1)
pub fn strndup_verdict(b: Vec<u8>, n: u64) -> Result<Vec<u8>, Errno> {
    if b.len() as u64 >= n { return Err(Errno::Enametoolong); }
    Ok(b)
}

/// The scan policy, over a copy primitive that reports how many bytes it could
/// NOT transfer — the same contract `raw_copy_from_user` has, so a fault is
/// distinguishable from a short but complete read.
///
/// Examine at most one word at a time, bounded by the current user page.
/// Accumulate in a small kernel buffer so short results allocate once, only
/// for bytes belonging to the string. # C: O(bytes read)
pub fn scan_cstr(
    base: u64,
    count: u64,
    copy: impl FnMut(&mut [u8], u64) -> usize,
) -> Result<Vec<u8>, Errno> {
    scan_buffered(base, count, &mut [0; 64], copy).map(Cow::into_owned)
}

/// Strict bounded import with caller-owned space for short strings. # C: O(length)
pub fn strndup_user_buffered(base: u64, count: u64, buf: &mut [u8; 64]) -> Result<Cow<'_, [u8]>, Errno> {
    let bytes = scan_buffered(base, count, buf, read_chunk)?;
    if bytes.len() as u64 >= count { return Err(Errno::Enametoolong); }
    Ok(bytes)
}

fn scan_buffered(
    base: u64, count: u64, buf: &mut [u8; 64],
    mut copy: impl FnMut(&mut [u8], u64) -> usize,
) -> Result<Cow<'_, [u8]>, Errno> {
    if base >= USER_VA_END { return Err(Errno::Efault); }
    let size = count.min(buf.len() as u64) as usize;
    let read = scan_prefix(&mut buf[..size], base, &mut copy)?;
    if read < size || read as u64 == count { return Ok(Cow::Borrowed(&buf[..read])); }
    let mut out = buf.to_vec();
    while (out.len() as u64) < count {
        let done = out.len() as u64;
        let size = (count - done).min(buf.len() as u64) as usize;
        let read = scan_prefix(&mut buf[..size], base + done, &mut copy)?;
        out.extend_from_slice(&buf[..read]);
        if read < size { break; }
    }
    Ok(Cow::Owned(out))
}

#[cfg(test)] mod tests;
