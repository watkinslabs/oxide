// 020 writev — one syscall, one file (docs/53 §0). Moved verbatim from fs.rs.

use syscall::SyscallArgs;
use syscall::errno::Errno;
#[cfg(test)]
use crate::socket;

use crate::iov::{import_iovec, IovDir};
use crate::rwf::UIO_MAXIOV;

#[cfg(target_os = "oxide-kernel")]
fn current_task() -> Option<&'static sched::Task> { sched::live::current() }

#[cfg(not(target_os = "oxide-kernel"))]
fn current_task() -> Option<&'static sched::Task> { sched::current() }

// DIAG (debug-stderr): lightweight fd==2 echo for the writev path (no ld.so
// verassert VMA dump), mirroring 001_write's trace_stderr_write.
#[cfg(all(feature = "debug-stderr", not(feature = "debug-atexit")))]
fn trace_stderr_echo(fd: i32, bytes: &[u8]) {
    if fd != 2 { return; }
    let n = core::cmp::min(bytes.len(), 512);
    klog::write_raw(b"[STDERR t=");
    if let Some(c) = sched::live::current() {
        klog::write_dec_u64(c.tid as u64);
        klog::write_raw(b" ");
        // comm is spinlock-guarded storage; snapshot + trim, never a field read.
        let comm = c.comm_bytes();
        klog::write_raw(sched::Task::comm_trim(&comm).as_bytes());
    }
    klog::write_raw(b"] ");
    klog::write_raw(&bytes[..n]);
    if n < bytes.len() { klog::write_raw(b"...<truncated>"); }
    if n == 0 || bytes[n - 1] != b'\n' { klog::write_raw(b"\n"); }
}

#[cfg(feature = "debug-atexit")]
fn trace_stderr_writev(fd: i32, bytes: &[u8]) {
    if fd != 2 {
        return;
    }

    let mut n = bytes.len();
    if n > 512 {
        n = 512;
    }

    // Tag each fragment with the writing tid: glibc splits one LD_DEBUG line
    // across several writes and multiple processes interleave, so an untagged
    // stream is unreconstructable. `[DYNERR t=<tid>]` lets a post-pass demux
    // per-process and read the exact `vn_file` of the last "checking for
    // version" line before each assert.
    klog::write_raw(b"[DYNERR t=");
    if let Some(c) = sched::live::current() { klog::write_dec_u64(c.tid as u64); }
    klog::write_raw(b"] ");
    klog::write_raw(&bytes[..n]);
    if n < bytes.len() {
        klog::write_raw(b"...<truncated>");
    }
    if n == 0 || bytes[n - 1] != b'\n' {
        klog::write_raw(b"\n");
    }

    // On the ld.so `_dl_check_map_versions` assertion (needed != NULL), dump the
    // failing process's full VMA layout so library placement (overlap / wrong
    // load bias / missing map) can be inspected directly — the loader scope is
    // built from exactly these mappings. `off`/ino per File VMA identifies the
    // library and confirms the file->va offset. # C: O(N_vmas)
    let is_verassert = bytes.windows(9).any(|w| w == b"needed !=")
        || bytes.windows(12).any(|w| w == b"Inconsistenc");
    if is_verassert {
        if let Some(c) = sched::live::current() {
            // SAFETY: running task on this CPU; sole mm reader here.
            if let Some(mm) = unsafe { c.mm_ref() } {
                klog::write_raw(b"[VMADUMP] tid=");
                klog::write_dec_u64(c.tid as u64);
                klog::write_raw(b" root="); klog::write_hex_u64(mm.root_pa());
                klog::write_raw(b"\n");
                let mut prev_end = 0u64;
                for v in mm.snapshot_vmas() {
                    klog::write_raw(b"  [");
                    klog::write_hex_u64(v.start.as_u64());
                    klog::write_raw(b",");
                    klog::write_hex_u64(v.end.as_u64());
                    klog::write_raw(b") prot=");
                    klog::write_hex_u64(v.prot.bits() as u64);
                    // Overlap with the previous (ascending) VMA = the smoking gun.
                    if v.start.as_u64() < prev_end {
                        klog::write_raw(b" **OVERLAP prev_end=");
                        klog::write_hex_u64(prev_end);
                        klog::write_raw(b"**");
                    }
                    prev_end = v.end.as_u64();
                    match &v.backing {
                        vmm::VmaBacking::File { backing, off } => {
                            klog::write_raw(b" File ino="); klog::write_hex_u64(backing.ino());
                            klog::write_raw(b" off="); klog::write_hex_u64(*off);
                        }
                        vmm::VmaBacking::Anonymous => klog::write_raw(b" Anon"),
                        _ => klog::write_raw(b" Other"),
                    }
                    klog::write_raw(b"\n");
                }
                // A link_map walk used to live here, keyed off a hardcoded
                // ld.so base (the old fixed `INTERP_LOAD_BIAS` 0x40000000).
                // ASLR places the interpreter through the mmap arena now, so no
                // compile-time constant can name `_r_debug` any more; the walk
                // is gone rather than left reading a wrong address.
            }
        }
    }
}

/// `sys_writev(fd, iov, iovcnt)` — slot 20. Imports the Linux `iovec` array,
/// applies `UIO_MAXIOV`/`MAX_RW_COUNT`, then dispatches one vectored VFS write
/// so the open-file cursor advances atomically across the whole request.
/// # C: O(iovcnt + sum(iov[i].len))
pub fn sys_writev(args: &SyscallArgs) -> i64 {
    let fd     = args.a0 as i32;
    let iov    = args.a1;
    let iovcnt = args.a2;
    let cur = match current_task() {
        Some(c) => c,
        None    => return -(Errno::Ebadf.as_i32() as i64),
    };
    // SAFETY: running task on this CPU; preempt-off; sole reader of fd_table slot.
    // Borrow current->files like Linux; the running task cannot replace this
    // table while the syscall is executing.
    let fdt = match unsafe { cur.fd_table_ref() } {
        Some(t) => t.as_ref(),
        None    => {
            let ret = -(Errno::Ebadf.as_i32() as i64);
            cur.account_write_result(ret);
            return ret;
        }
    };
    let file = match fdt.get(fd) {
        Ok(f)  => f,
        Err(_) => {
            let ret = -(Errno::Ebadf.as_i32() as i64);
            cur.account_write_result(ret);
            return ret;
        }
    };
    if !file.f_mode().contains(vfs::Fmode::WRITE) {
        let ret = -(Errno::Ebadf.as_i32() as i64);
        cur.account_write_result(ret);
        return ret;
    }
    if iovcnt > UIO_MAXIOV {
        let ret = -(Errno::Einval.as_i32() as i64);
        cur.account_write_result(ret);
        return ret;
    }
    if let Err(e) = ::fs::inotify::check_file_area_perm(&file.inode(), true, Some(file.pos()), 0) {
        let ret = -(e.as_i32() as i64);
        cur.account_write_result(ret);
        return ret;
    }
    let mut source = match import_iovec(iov, iovcnt, IovDir::Source) {
        Ok(source) => source,
        Err(ret) => { cur.account_write_result(ret); return ret; }
    };
    #[cfg(feature = "debug-atexit")]
    {
        let trace_bufs = match vfs::WriteSource::copy_prefix(&source,
            vfs::WriteSource::remaining(&source)) {
            Ok(bufs) => bufs,
            Err(e) => { let ret = -(e as i64); cur.account_write_result(ret); return ret; }
        };
        for bytes in &trace_bufs { trace_stderr_writev(fd, bytes); }
    }
    #[cfg(all(feature = "debug-stderr", not(feature = "debug-atexit")))]
    {
        let trace_bufs = match vfs::WriteSource::copy_prefix(&source,
            vfs::WriteSource::remaining(&source)) {
            Ok(bufs) => bufs,
            Err(e) => { let ret = -(e as i64); cur.account_write_result(ret); return ret; }
        };
        for bytes in &trace_bufs { trace_stderr_echo(fd, bytes); }
    }
    // Only sockets need the send-policy context and family classification.
    // Linux sends ordinary files straight through vfs_writev/do_iter_write;
    // constructing SendContext here used to lock and clone the task's Landlock
    // domain, clone the file, and probe three socket owners even for /dev/null.
    // One VFS iterator call still owns the complete imported iovec.
    let wr = if file.inode().file_type() == vfs::FileType::Socket {
        let context = socket::SendContext::new(cur);
        socket::writev_source(&context, file.clone(), &mut source)
    } else {
        file.write_source(&mut source).map_err(socket::Error::from)
    };
    #[cfg(feature = "debug-udevdb")]
    {
        let rv = match &wr { Ok(n) => *n as i64, Err(e) => -(*e as i64) };
        crate::namei_common::trace_udevdb_file(b"writev", &file, rv);
    }
    let ret = match wr {
        Ok(n)  => n as i64,
        Err(e) => -(e as i64),
    };
    cur.account_write_result(ret);
    ret
}
