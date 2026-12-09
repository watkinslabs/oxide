// Exec failure policy, ungated so hosted tests reach it (the execve slot files
// are kernel-gated). Two decisions:
//   * `fails_fatally` — exec's point of no return: before it a failure returns
//     its errno to an intact caller; past it the old image is gone, so the task
//     takes a fatal SIGSEGV unless a fatal signal is already pending.
//   * `read_image` — the image read: its buffer is reserved fallibly, so an
//     image larger than free memory fails the exec with ENOMEM.

use alloc::vec::Vec;
use syscall::errno::Errno;

/// Whether a failed exec must be killed with SIGSEGV. `past` = the point of no
/// return was crossed; `fatal_pending` = a SIGKILL is already queued, which
/// ends the task without help. # C: O(1)
pub const fn fails_fatally(past: bool, fatal_pending: bool) -> bool { past && !fatal_pending }

/// Read a `total`-byte image through `read(offset, buf) -> bytes`, stopping
/// at the first short read of zero (end of file). ENOMEM when the buffer
/// cannot be reserved; EIO when a read fails. # C: O(total)
pub fn read_image(total: u64, mut read: impl FnMut(u64, &mut [u8]) -> Result<usize, ()>)
    -> Result<Vec<u8>, Errno>
{
    let total = usize::try_from(total).map_err(|_| Errno::Enomem)?;
    let mut out = Vec::new();
    out.try_reserve_exact(total).map_err(|_| Errno::Enomem)?;
    out.resize(total, 0u8);
    let mut off = 0usize;
    while off < total {
        match read(off as u64, &mut out[off..]) {
            Ok(0) => break,
            Ok(n) => off += n,
            Err(()) => return Err(Errno::Eio),
        }
    }
    out.truncate(off);
    Ok(out)
}

#[cfg(test)] #[path = "tests/exec_ponr.rs"] mod tests;
