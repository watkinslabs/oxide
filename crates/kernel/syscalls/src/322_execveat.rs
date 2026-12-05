// sys_execveat (NR_EXECVEAT=322) per docs/53§0 — per-syscall-file module.
// ABI shim: validates the AT_* flags, resolves the target the way
// `do_execveat_common`/`do_open_execat` do, then hands a resolved pathname to
// the shared `execve_inner`. The flag/empty-path/file-type rules live in
// `execveat_at.rs` (non-gated, hosted-tested); shared execve machinery lives
// in `execve_common.rs`.

#![cfg(target_os = "oxide-kernel")]

use alloc::string::String;
use syscall::SyscallArgs;
use syscall::errno::Errno;

use crate::execveat_at::{
    AT_EXECVE_CHECK, AT_SYMLINK_NOFOLLOW, empty_path_verdict, exec_filename,
    exec_path_inaccessible, may_exec_file_type, needs_dirfd_base, validate_flags,
};
use crate::pathresolve::AT_FDCWD;
use crate::s059_execve::execve_inner;

#[inline]
fn err(e: Errno) -> i64 { -(e.as_i32() as i64) }

/// `execveat(dirfd, path, argv, envp, flags)` — `SYSCALL_DEFINE5(execveat)`.
/// `AT_EMPTY_PATH` execs the open file description behind
/// `dirfd` (the kernel side of `fexecve(3)`); a relative pathname resolves
/// from `dirfd`; `AT_SYMLINK_NOFOLLOW` refuses a symlink target with `ELOOP`;
/// `AT_EXECVE_CHECK` runs the checks and returns without exec'ing.
/// # C: O(path + dentry depth) + execve_inner cost
pub fn sys_execveat(args: &SyscallArgs) -> i64 {
    let dirfd = args.a0 as i32;
    let pathp = args.a1;
    let argv  = args.a2;
    let envp  = args.a3;
    // Linux declares `int flags`; only the low 32 bits reach the handler.
    let flags = args.a4 as u32;
    // `do_open_execat` rejects undefined bits BEFORE `do_file_open` unwraps
    // the `getname_uflags` result, so EINVAL outranks the EFAULT/ENOENT a bad
    // or empty pathname would otherwise produce.
    if let Err(e) = validate_flags(flags) { return err(e); }
    let empty = match crate::pathresolve::at_path_empty(pathp) {
        Ok(b) => b, Err(rv) => return rv,
    };
    if empty {
        if let Err(e) = empty_path_verdict(flags) { return err(e); }
        return exec_open_fd(dirfd, argv, envp, flags);
    }
    exec_pathname(dirfd, pathp, argv, envp, flags)
}

/// `AT_EMPTY_PATH`: exec the file description `dirfd` already holds.
/// `path_init` fetches it with `fd_raw` — so an `O_PATH` fd is accepted — and
/// `may_open` then applies the file-type ladder to its inode (an `AT_FDCWD`
/// "empty path" lands on the cwd DIRECTORY, hence EACCES).
/// # C: O(1) + execve_inner cost
fn exec_open_fd(dirfd: i32, argv: u64, envp: u64, flags: u32) -> i64 {
    let cur = match sched::live::current() { Some(c) => c, None => return err(Errno::Ebadf) };
    // SAFETY: running task; sole reader of fd_table slot per `13§5`.
    let fdt = match unsafe { cur.fd_table_ref() } {
        Some(t) => t.clone(), None => return err(Errno::Ebadf),
    };
    let inode = if dirfd == AT_FDCWD {
        match cur.fs_cwd_vfs() { Some(p) => p.inode().clone(), None => return err(Errno::Ebadf) }
    } else {
        match fdt.get(dirfd) { Ok(f) => f.inode().clone(), Err(_) => return err(Errno::Ebadf) }
    };
    if let Err(e) = may_exec_file_type(inode.file_type()) { return err(e); }
    if flags & AT_EXECVE_CHECK != 0 { return exec_permission(&inode); }
    // Exec the open file description, never a re-walked pathname: `/dev/fd/N`
    // is the spelling `alloc_bprm` records AND the one oxide's
    // `pathresolve::lookup::dup_fd_target` short-circuits to
    // `proc_fd_file` — a pure string fast-path that needs no `/proc` mount, so
    // a sealed memfd (whose synthetic d_path can never re-resolve on any
    // filesystem) still execs. That made-up name dies with a close-on-exec
    // descriptor, and the task is named for the file itself.
    let origin = crate::execve_common::ExecOrigin {
        path_inaccessible: exec_path_inaccessible(dirfd, "", fdt.cloexec(dirfd).unwrap_or(false)),
        comm_from_dentry: dirfd != AT_FDCWD,
    };
    exec_with_origin(exec_filename(dirfd, ""), argv, envp, origin, None)
}

/// Non-empty pathname. Resolution starts at `dirfd` unless the pathname is
/// absolute or `dirfd` is `AT_FDCWD` (`path_init`). A walk this shim made is
/// the file exec runs (`do_open_execat`), never re-resolved by name; a
/// dirfd-relative exec is named `/dev/fd/N/<pathname>` (`alloc_bprm`).
/// # C: O(components × dir-lookup) + execve_inner cost
fn exec_pathname(dirfd: i32, pathp: u64, argv: u64, envp: u64, flags: u32) -> i64 {
    let raw = match crate::namei_common::read_user_path(pathp) { Ok(s) => s, Err(rv) => return rv };
    let nofollow = flags & AT_SYMLINK_NOFOLLOW != 0;
    let at_base  = needs_dirfd_base(dirfd, &raw);
    let check    = flags & AT_EXECVE_CHECK != 0;
    if !(at_base || nofollow || check) { return exec_with_origin(raw, argv, envp, Default::default(), None); }
    // `AT_SYMLINK_NOFOLLOW` clears `LOOKUP_FOLLOW`.
    let lf = vfs::LookupFlags { no_follow_final: nofollow, follow: !nofollow, ..Default::default() };
    let vp = match crate::pathresolve::resolve_at_path(dirfd, &raw, lf) {
        Ok(vp) => vp,
        // An absolute or cwd-relative miss without AT_EXECVE_CHECK still
        // reaches `execve_inner`'s own open, which reports the error.
        Err(rv) => if at_base || check { return rv; } else { return exec_with_origin(raw, argv, envp, Default::default(), None); },
    };
    if let Err(e) = may_exec_file_type(vp.inode().file_type()) { return err(e); }
    // The full gate, mount included: Linux's `AT_EXECVE_CHECK` runs the
    // same `may_open` a real exec would, so a `noexec` mount answers EACCES.
    if check { return match crate::pathresolve::exec_permission(&vp) { Ok(()) => 0, Err(rc) => rc }; }
    let cloexec = dirfd_cloexec(dirfd);
    let origin = crate::execve_common::ExecOrigin {
        path_inaccessible: exec_path_inaccessible(dirfd, &raw, cloexec),
        comm_from_dentry: false,
    };
    exec_with_origin(exec_filename(dirfd, &raw), argv, envp, origin, Some(vp))
}

/// Whether `dirfd` is marked close-on-exec. # C: O(1)
fn dirfd_cloexec(dirfd: i32) -> bool {
    if dirfd == AT_FDCWD { return false; }
    let Some(cur) = sched::live::current() else { return false; };
    // SAFETY: running task; sole reader of fd_table slot per `13§5`.
    let Some(fdt) = (unsafe { cur.fd_table_ref() }) else { return false; };
    fdt.cloexec(dirfd).unwrap_or(false)
}

/// `AT_EXECVE_CHECK` for an exec'able reached through a file
/// DESCRIPTOR, which carries no resolved mount: everything `bprm_execve` does
/// up to and including the credential check runs, then the call returns without
/// parsing or replacing the image. The pathname form uses
/// `pathresolve::exec_permission`, which adds the `noexec` mount test.
/// # C: O(1)
fn exec_permission(inode: &vfs::InodeRef) -> i64 {
    match vfs::inode_permission(inode, vfs::MAY_EXEC, &crate::pathresolve::current_cred()) {
        Ok(()) => 0,
        Err(e) => crate::namei_common::errno_from_vfs(e),
    }
}

/// Hand the recorded name, and the file already opened for it when this
/// shim walked one, to the shared execve body. `execve_inner` reads argv/envp
/// from `a1`/`a2`.
/// # C: execve_inner cost
fn exec_with_origin(path: String, argv: u64, envp: u64, origin: crate::execve_common::ExecOrigin,
    opened: Option<vfs::VfsPath>) -> i64 {
    let sa = SyscallArgs { a0: 0, a1: argv, a2: envp, a3: 0, a4: 0, a5: 0 };
    execve_inner(&sa, path.into_bytes(), origin, opened)
}
