// 018 pwrite64 — one syscall, one file (docs/53 §0). Moved verbatim from fs.rs.

use alloc::vec;
use alloc::vec::Vec;
use syscall::SyscallArgs;
use syscall::errno::Errno;

#[cfg(target_os = "oxide-kernel")]
fn current_task() -> Option<&'static sched::Task> { sched::live::current() }

#[cfg(not(target_os = "oxide-kernel"))]
fn current_task() -> Option<&'static sched::Task> { sched::current() }

struct UserSlice {
    base: u64,
    len: usize,
    consumed: usize,
}

fn fault_in_user_readable(base: u64, len: usize) -> vfs::KResult<()> {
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

impl vfs::WriteSource for UserSlice {
    fn remaining(&self) -> usize { self.len - self.consumed }

    fn copy_prefix(&self, len: usize) -> vfs::KResult<Vec<Vec<u8>>> {
        if len > self.remaining() { return Err(vfs::VfsError::Einval); }
        let mut bytes = vec![0u8; len];
        uaccess::copy_from_user(&mut bytes, self.base + self.consumed as u64)
            .map_err(|_| vfs::VfsError::Efault)?;
        Ok(vec![bytes])
    }

    fn copy_into(&self, dst: &mut [u8]) -> vfs::KResult<usize> {
        if dst.len() > self.remaining() { return Err(vfs::VfsError::Einval); }
        Ok(uaccess::copy_from_user_atomic(dst, self.base + self.consumed as u64))
    }

    fn fault_in(&self, len: usize) -> vfs::KResult<()> {
        if len > self.remaining() { return Err(vfs::VfsError::Einval); }
        fault_in_user_readable(self.base + self.consumed as u64, len)
    }

    fn advance(&mut self, len: usize) {
        debug_assert!(len <= self.remaining());
        self.consumed += len;
    }
}

/// `sys_pwrite64(fd, buf, cnt, off)` — slot 18. Mirrors pread64.
/// # C: O(cnt)
pub fn sys_pwrite64(args: &SyscallArgs) -> i64 {
    #[cfg(feature = "debug-syscost")]
    let setup_phase = crate::syscost_phase::Phase::start(crate::syscost_phase::PH_PWRITE_SETUP);
    let fd  = args.a0 as i32;
    let buf = args.a1;
    let mut cnt = args.a2 as usize;
    let off = args.a3;
    if (off as i64) < 0 { return -(Errno::Einval.as_i32() as i64); }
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
    if !file.f_mode().contains(vfs::Fmode::PWRITE) {
        return -(Errno::Espipe.as_i32() as i64);
    }
    if !file.f_mode().contains(vfs::Fmode::WRITE) {
        return -(Errno::Ebadf.as_i32() as i64);
    }
    if cnt != 0 {
        if let Err(rv) = crate::userbuf::validate_user_buf_readable(buf, cnt as u64, 1) { return rv; }
        cnt = crate::userbuf::clamp_rw_count(cnt);
    }
    let pos = crate::write_common::positional_write_pos(&file, off);
    if let Err(e) = ::fs::inotify::check_file_area_perm(&file.inode(), true, Some(pos), cnt as u64) {
        return -(e.as_i32() as i64);
    }
    cnt = match crate::write_common::rlimit_fsize_cap(&cur, &file, pos, cnt, true) {
        Ok(n)  => n,
        Err(e) => return e,
    };
    if let Err(e) = file.check_direct_io_alignment(buf, pos, cnt) { return -(e as i64); }
    #[cfg(feature = "debug-syscost")]
    drop(setup_phase);
    #[cfg(feature = "debug-syscost")]
    let backend_phase = crate::syscost_phase::Phase::start(crate::syscost_phase::PH_PWRITE_BACKEND);
    let ret = if file.flags().contains(vfs::OpenFlags::O_DIRECT) {
        // Direct I/O owns alignment and DMA lifetime through kernel storage.
        let mut bounce = vec![0u8; cnt];
        if cnt != 0 && uaccess::copy_from_user(&mut bounce, buf).is_err() {
            return -(Errno::Efault.as_i32() as i64);
        }
        match file.pwrite(&bounce, off as i64) {
            Ok(n) => n as i64,
            Err(e) => crate::namei_common::errno_from_vfs(e),
        }
    } else {
        let mut source = UserSlice { base: buf, len: cnt, consumed: 0 };
        match file.pwrite_source(&mut source, off as i64) {
            Ok(n) => n as i64,
            Err(e) => crate::namei_common::errno_from_vfs(e),
        }
    };
    #[cfg(feature = "debug-syscost")]
    drop(backend_phase);
    #[cfg(feature = "debug-syscost")]
    let account_phase = crate::syscost_phase::Phase::start(crate::syscost_phase::PH_PWRITE_ACCOUNT);
    cur.account_write_result(ret);
    #[cfg(feature = "debug-syscost")]
    drop(account_phase);
    ret
}
