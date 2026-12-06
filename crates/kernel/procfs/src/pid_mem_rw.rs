// `/proc/<pid>/mem` decisions: open verdict, the page-chunked transfer loop
// and its result accounting, and `llseek`. No target gate — hosted-tested by
// `pid_mem_rw/tests.rs`; `live/pid_mem_file.rs` supplies live task state.

use vfs::{KResult, SeekFrom, VfsError};

#[cfg(test)] mod tests;

/// Transfer chunk: one page, the bounce size of the reference loop.
pub const MEM_CHUNK: usize = 4096;

/// Facts `mem_open` needs about the target, in the order they are judged.
pub struct MemOpenFacts { pub task_found: bool, pub has_mm: bool, pub owns_mm: bool, pub may_attach: bool }

/// Open verdict: no task or no mm (kernel thread, exited) is `ESRCH`; a
/// foreign mm the caller may not attach to (PTRACE_MODE_ATTACH_FSCREDS) is
/// `EACCES`; the caller's own mm needs no check. # C: O(1)
pub fn mem_open_verdict(f: &MemOpenFacts) -> KResult<()> {
    if !f.task_found || !f.has_mm { return Err(VfsError::Esrch); }
    if !f.owns_mm && !f.may_attach { return Err(VfsError::Eacces); }
    Ok(())
}

/// `mem_rw` loop. `live` is false once the address space has no users (the
/// task exited or exec'd away): such a read or write moves nothing and
/// returns 0. Otherwise `xfer(addr, chunk)` moves up to one page; the first
/// chunk that moves nothing ends the loop, as `EIO` if nothing moved at all.
/// # C: O(len / MEM_CHUNK)
pub fn mem_rw(live: bool, addr: u64, len: usize, mut xfer: impl FnMut(u64, usize, usize) -> usize)
    -> KResult<usize>
{
    if !live { return Ok(0); }
    let mut done = 0usize;
    while done < len {
        let this = (len - done).min(MEM_CHUNK);
        let n = xfer(addr.wrapping_add(done as u64), done, this);
        if n == 0 { return if done == 0 { Err(VfsError::Eio) } else { Ok(done) }; }
        done += n;
    }
    Ok(done)
}

/// `mem_lseek`: SEEK_SET stores the offset, SEEK_CUR adds to the cursor, both
/// as unsigned addresses (no negative-offset refusal); every other whence is
/// `EINVAL`. # C: O(1)
pub fn mem_lseek(pos: u64, whence: SeekFrom, off: i64) -> KResult<u64> {
    match whence {
        SeekFrom::Start   => Ok(off as u64),
        SeekFrom::Current => Ok(pos.wrapping_add(off as u64)),
        _ => Err(VfsError::Einval),
    }
}
