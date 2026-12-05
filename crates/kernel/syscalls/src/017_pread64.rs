// 017 pread64 — one syscall, one file (docs/53 §0). Moved verbatim from fs.rs.

use syscall::SyscallArgs;
use syscall::errno::Errno;

#[cfg(target_os = "oxide-kernel")]
fn current_task() -> Option<&'static sched::Task> { sched::live::current() }

#[cfg(not(target_os = "oxide-kernel"))]
fn current_task() -> Option<&'static sched::Task> { sched::current() }

struct UserDestination {
    base: u64,
    len: usize,
    copied: usize,
}

fn fault_in_user_writable(base: u64, len: usize) -> vfs::KResult<()> {
    if len == 0 { return Ok(()); }
    let end = base.checked_add(len as u64).ok_or(vfs::VfsError::Efault)?;
    let mut at = base;
    let mut byte = [0u8; 1];
    loop {
        uaccess::copy_from_user(&mut byte, at).map_err(|_| vfs::VfsError::Efault)?;
        uaccess::copy_to_user(at, &byte).map_err(|_| vfs::VfsError::Efault)?;
        let next = (at | (hal::PAGE_SIZE_BYTES - 1)).saturating_add(1);
        if next >= end { break; }
        at = next;
    }
    Ok(())
}

impl vfs::ReadDestination for UserDestination {
    fn remaining(&self) -> usize { self.len - self.copied }

    fn copy_from(&mut self, src: &[u8]) -> usize {
        let len = src.len().min(self.remaining());
        // SAFETY: admission checked the complete range; raw usercopy recovers
        // a concurrent unmap and reports the successfully published prefix.
        let left = unsafe {
            uaccess::raw_copy_to_user(self.base + self.copied as u64, src.as_ptr(), len)
        };
        let copied = len - left;
        self.copied += copied;
        copied
    }

    fn copy_from_atomic(&mut self, src: &[u8]) -> usize {
        let len = src.len().min(self.remaining());
        let copied = uaccess::copy_to_user_atomic(self.base + self.copied as u64, &src[..len]);
        self.copied += copied;
        copied
    }

    fn fault_in(&mut self, len: usize) -> vfs::KResult<()> {
        if len > self.remaining() { return Err(vfs::VfsError::Einval); }
        fault_in_user_writable(self.base + self.copied as u64, len)
    }
}

/// `sys_pread64(fd, buf, cnt, off)` — slot 17.
/// # C: O(cnt)
pub fn sys_pread64(args: &SyscallArgs) -> i64 {
    let fd  = args.a0 as i32;
    let buf = args.a1;
    let mut cnt = args.a2 as usize;
    let off = args.a3 as i64;
    if off < 0 { return -(Errno::Einval.as_i32() as i64); }
    let cur = match current_task() {
        Some(c) => c, None => return -(Errno::Ebadf.as_i32() as i64),
    };
    // SAFETY: running task on this CPU; preempt-off; sole reader of fd_table slot.
    // Borrow current->files like Linux; the running task cannot replace this
    // table while the syscall is executing.
    let fdt = match unsafe { cur.fd_table_ref() } {
        Some(t) => t.as_ref(), None => return -(Errno::Ebadf.as_i32() as i64),
    };
    let file = match fdt.get(fd) {
        Ok(f) => f, Err(_) => return -(Errno::Ebadf.as_i32() as i64),
    };
    if !file.f_mode().contains(vfs::Fmode::PREAD) {
        return -(Errno::Espipe.as_i32() as i64);
    }
    if !file.f_mode().contains(vfs::Fmode::READ) {
        return -(Errno::Ebadf.as_i32() as i64);
    }
    if let Err(e) = ::fs::inotify::check_file_area_perm(&file.inode(), false, Some(off as u64), cnt as u64) {
        return -(e.as_i32() as i64);
    }
    if cnt == 0 {
        let mut empty: [u8; 0] = [];
        let ret = match file.pread(&mut empty, off) {
            Ok(n)  => n as i64,
            Err(e) => crate::namei_common::errno_from_vfs(e),
        };
        cur.account_read_result(ret);
        return ret;
    }
    if let Err(rv) = crate::userbuf::validate_user_buf_writable(buf, cnt as u64, 1) { return rv; }
    cnt = crate::userbuf::clamp_rw_count(cnt);
    if let Err(e) = file.check_direct_io_alignment(buf, off as u64, cnt) { return -(e as i64); }
    let mut destination = UserDestination { base: buf, len: cnt, copied: 0 };
    // Route through File so the full gate chain and post-read hooks remain in
    // one owner. Buffered filesystems can publish cache bytes directly.
    let ret = match file.pread_destination(&mut destination, off) {
        Ok(n) => n as i64,
        Err(e) => crate::namei_common::errno_from_vfs(e),
    };
    cur.account_read_result(ret);
    ret
}
