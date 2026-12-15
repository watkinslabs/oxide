// Shared execve/execveat machinery split out of execve.rs per
// docs/53§0 (per-syscall-file modules). Holds the non-pub helpers
// used by both 059_execve.rs and 322_execveat.rs: caught-signal
// reset, per-execve state reset, user-path read, file-cap apply,
// and the kernel side of the binfmt rewrite loop (`elf_load::binprm`).
//
// SvcFrame note (aarch64): the aarch64 execve_inner patches the
// saved SVC frame via `crate::arch_frame::current_svc_frame()` so the
// eret epilogue restores ELR_EL1 / SP_EL0 / SPSR_EL1 / x0 from the
// live saved tail — see the per-arch `execve_inner` in
// 059_execve.rs.

#![cfg(target_os = "oxide-kernel")]

use syscall::errno::Errno;

/// Linux `bprm_execve`'s deferred `RLIMIT_NPROC` failure:
///
/// ```text
/// if ((current->flags & PF_NPROC_EXCEEDED) &&
///     is_rlimit_overlimit(current_ucounts(), UCOUNT_RLIMIT_NPROC, rlimit(RLIMIT_NPROC)))
///         return -EAGAIN;
/// current->flags &= ~PF_NPROC_EXCEEDED;
/// ```
///
/// The failure `setuid(2)` could not report — because too much software
/// ignores its return value — lands here instead, on the first `execve` the
/// task attempts while its new account is over quota. A task that came back
/// under the limit in the meantime is let through and disarmed, so a
/// transient overrun does not poison every later exec.
///
/// Returns `Some(-EAGAIN)` when the exec must be refused, before ANY of the
/// image is opened or committed.
/// # C: O(user namespace depth)
pub(crate) fn nproc_admits(cur: &sched::Task) -> Option<i64> {
    if sched::ucounts::execve_admits(cur) { return None; }
    Some(-(Errno::Eagain.as_i32() as i64))
}

/// Exec past its point of no return (Linux `bprm->point_of_no_return`): the
/// old image is gone, so no failure may reach it. Obtained only through
/// [`point_of_no_return`], once the new mm is about to be installed; every
/// later failure of the ELF and PE execs leaves through [`NoReturn::fail`].
///
/// Linux marks the point before `de_thread`; here `de_thread` and the
/// `exec_update` retry precede it. `de_thread` fails only with a fatal signal
/// pending, where the mark forces nothing, and the retry re-runs the exec on an
/// intact image, so neither outcome changes.
pub(crate) struct NoReturn<'a>(&'a sched::Task);

/// Cross exec's point of no return. # C: O(1)
pub(crate) fn point_of_no_return(cur: &sched::Task) -> NoReturn<'_> { NoReturn(cur) }

impl NoReturn<'_> {
    /// `bprm_execve`'s failure arm: SIGSEGV the task unless a fatal signal is
    /// already pending, then hand back `rc`, which no user code observes.
    /// # C: O(1)
    pub(crate) fn fail(&self, rc: i64) -> i64 {
        if crate::exec_ponr::fails_fatally(true, sched::live::fatal_kill_pending(self.0)) {
            sched::live::force_fatal_sig(sched::Signum::Sigsegv);
        }
        rc
    }
}

/// The argument and environment views the stack writer takes and the
/// `/proc` records exec publishes, built before the point of no return so their
/// argument-sized allocations fail the exec with ENOMEM instead of after it.
pub(crate) struct ExecStrings<'a> {
    pub argv: alloc::vec::Vec<&'a [u8]>,
    pub envp: alloc::vec::Vec<&'a [u8]>,
    pub cmdline: alloc::string::String,
    pub environ: alloc::string::String,
}

/// Build [`ExecStrings`]. `Err` is `-ENOMEM`. # C: O(argument bytes)
pub(crate) fn exec_strings<'a>(argv: &'a [alloc::vec::Vec<u8>], envp: &'a [alloc::vec::Vec<u8>])
    -> Result<ExecStrings<'a>, i64>
{
    let nomem = -(Errno::Enomem.as_i32() as i64);
    let views = |v: &'a [alloc::vec::Vec<u8>]| -> Result<alloc::vec::Vec<&'a [u8]>, i64> {
        let mut out = alloc::vec::Vec::new();
        out.try_reserve_exact(v.len()).map_err(|_| nomem)?;
        out.extend(v.iter().map(|s| s.as_slice()));
        Ok(out)
    };
    let (argv, envp) = (views(argv)?, views(envp)?);
    let cmdline = sched::argv_to_cmdline(&argv).ok_or(nomem)?;
    let environ = sched::argv_to_cmdline(&envp).ok_or(nomem)?;
    Ok(ExecStrings { argv, envp, cmdline, environ })
}

/// The errno a failed ELF load returns: `ENOMEM` for memory it could not get,
/// `ENOEXEC` for an image it cannot run. # C: O(1)
pub(crate) fn load_errno(e: elf_load::LoadError) -> i64 {
    let errno = if matches!(e, elf_load::LoadError::Enomem) { Errno::Enomem } else { Errno::Enoexec };
    -(errno.as_i32() as i64)
}

/// B46: reset caught signal handlers to SIG_DFL per execve(2) ABI.
/// "All signals that were being caught by the calling thread (set
/// to a value other than SIG_DFL and SIG_IGN) are reset to the
/// default disposition." Without this, a SIGCHLD handler installed
/// by init at e.g. 0x4925f9 leaks into every execve'd
/// child — when the child later forks its own grandchild and the
/// grandchild exits, SIGCHLD fires with handler=0x4925f9, but that
/// address is in init's text not the child's, so iretq lands
/// on an unmapped page and the child silently SIGSEGVs in its
/// waitpid path.
/// # C: O(1) — 64-slot scan.
pub(crate) fn reset_caught_signals(cur: &sched::Task) {
    cur.sigactions_ref().reset_caught();
    // Linux `flush_ptrace_hw_breakpoint(current)` on exec: a breakpoint set
    // against the old image names an address that now belongs to different
    // code, so leaving it armed traps the new program at an arbitrary point.
    sched::debugreg::clear(cur);
    #[cfg(target_arch = "aarch64")]
    sched::debugreg::arm::clear(cur);
}

/// F129: sweep all other per-task state Linux execve(2) resets:
///   * sigaltstack → SS_DISABLE (per sigaltstack(2): "The alternate
///     signal stack is reset on each call to execve(2)")
///   * robust futex list → null (per set_robust_list(2): "On exec
///     the head is set to NULL.")
///   * pdeath_sig → 0 (per prctl(PR_SET_PDEATHSIG): "is cleared upon
///     a call to execve")
///   * POSIX timers → all disarmed and cleared (per timer_create(2):
///     "Timers are not preserved across an execve(2)")
///   * RT signal queues → drained (per signal(7) sigqueue semantics:
///     queued info is task-private and dies with the program image)
/// Signal mask (sigprocmask) and pending bitmap are PRESERVED per
/// execve(2) "the set of signals pending is preserved across execve".
/// # SAFETY: running task on this CPU, preempt-off; sole writer to
/// every slot per `13§5` single-mutator invariant.
/// # C: O(N_timers + wall queue removals).
pub(crate) fn reset_per_execve_state(cur: &sched::Task) {
    use core::sync::atomic::Ordering;
    // Linux `begin_new_exec`: `me->flags &= ~PF_FORKNOEXEC`. A parent may only
    // `setpgid` a child that has not yet exec'd (POSIX EACCES otherwise), so
    // this bit is what closes the job-control window.
    cur.forknoexec.store(false, Ordering::Release);
    // sigaltstack disabled (Linux `sas_ss_reset` in `begin_new_exec`).
    cur.set_altstack(sched::sigaltstack::reset());
    // robust futex list dropped — stale user-VA into the old AS.
    cur.security.robust_list_head.store(0, Ordering::Release);
    cur.security.robust_list_len.store(0, Ordering::Release);
    // rseq registration points into the old userspace image.
    cur.security.rseq_ptr.store(0, Ordering::Release);
    cur.security.rseq_len.store(0, Ordering::Release);
    cur.security.rseq_sig.store(0, Ordering::Release);
    cur.security.rseq_slice_enabled.store(false, Ordering::Release);
    cur.security.rseq_slice_granted.store(false, Ordering::Release);
    cur.security.rseq_slice_expires_ns.store(0, Ordering::Release);
    cur.security.rseq_slice_yielded.store(false, Ordering::Release);
    // parent-death signal cleared — handler would be in the old text.
    cur.security.pdeathsig.store(0, Ordering::Release);
    // Linux `begin_new_exec`: `clear_syscall_work_syscall_user_dispatch(me)`.
    // The registration names a code range and a selector byte in the OLD
    // image; carrying it across execve would test the new program's PC
    // against the old dispatcher's window and SIGSYS it at random.
    cur.security.syscall_dispatch.clear();
    sched::syscall_work::set_user_dispatch(cur, false);
    // Linux `exec_task_namespaces`/`begin_new_exec` path resets
    // `signal->timer_create_restore_ids`: the option exists to restore a
    // checkpoint's timer ids, and the new image is not that checkpoint.
    cur.thread_group.timer_create_restore_ids.store(false, Ordering::Release);
    // `PR_SET_KEEPCAPS` is the SECBIT_KEEP_CAPS compatibility interface;
    // Linux clears that setting on every successful execve.
    cur.clear_keep_caps_after_exec();
    // alarm(2)/setitimer(2) interval timers survive execve; fork creates a
    // fresh Task with disarmed timer fields, matching Linux's lifetime rule.
    // POSIX timers do not survive execve. Remove their ordered deadline
    // entries before clearing process-owned timer state.
    sched::timers::clear_process_timers(cur);
    cur.clear_queued_records();
}

/// Linux `PATH_MAX` (`limits.h`): the largest pathname execve accepts,
/// NUL included. A pathname whose length reaches this bound without a
/// terminating NUL is rejected with `ENAMETOOLONG`, exactly as Linux's
/// `strndup_user(..., PATH_MAX)` in `getname_flags`/`do_execveat_common`.
const PATH_MAX: u64 = 4096;

/// Read a NUL-terminated path (up to `PATH_MAX` bytes incl. NUL) from a
/// userspace pointer into an owned Vec. Empty Vec ↔ NULL/empty user
/// pointer. Errors come back negated for the caller to forward:
///   * `EFAULT` — pointer at/above `USER_VA_END`, a path that runs into the
///     non-canonical/kernel half before terminating, or one that runs into a
///     page the caller has not mapped.
///   * `ENAMETOOLONG` — no NUL within `PATH_MAX` bytes.
/// Previously capped at 64 bytes, silently truncating any longer path
/// (e.g. `/usr/lib/systemd/user-environment-generators/30-systemd-\
/// environment-d-generator`, 79 bytes) into a garbage prefix that then
/// failed to resolve — every systemd generator/helper with a >64-byte
/// absolute path spuriously `execve`-ENOENT'd, breaking the PID1 and
/// `systemd --user` generator passes. Linux's cap is `PATH_MAX`.
/// # C: O(PATH_MAX)
pub(crate) fn read_user_exec_path(path_ptr: u64) -> Result<alloc::vec::Vec<u8>, i64> {
    if path_ptr == 0 { return Ok(alloc::vec::Vec::new()); }
    // Policy and the fault-recovered read both live in `uaccess`; the read
    // goes through the exception-table copy, so an unmapped in-range pointer
    // answers EFAULT instead of faulting the kernel.
    uaccess::strndup_user(path_ptr, PATH_MAX).map_err(|e| -(e.as_i32() as i64))
}

/// Read the exec image, falling back to the raw rootfs reader ONLY when the
/// pathname could not be resolved at all — during early boot the VFS root is
/// not mounted yet and `/init` has to come straight off the image. A permission
/// denial (`EACCES` from `may_open(..., MAY_EXEC)`, a `noexec` mount, a
/// directory) must never be papered over by the fallback: that is the whole
/// point of the check.
///
/// `None` for the resolved path means "no inode behind this image", which the
/// credential transition reads as no setuid bits, no file caps and no
/// `mnt_may_suid`.
/// # C: O(components) + O(prefix/PAGE)
pub(crate) fn open_exec_image(path: &[u8])
    -> Result<(alloc::vec::Vec<u8>, Option<vfs::VfsPath>), i64>
{
    match crate::pathresolve::open_exec(path) {
        Ok((blob, vp)) => Ok((blob, Some(vp))),
        Err(rc) => {
            let unresolved = rc == -(Errno::Enoent.as_i32() as i64)
                || rc == -(Errno::Enotdir.as_i32() as i64);
            if !unresolved { return Err(rc); }
            match ext4::rootfs::read_file(path) {
                Some(blob) => Ok((blob, None)),
                None => Err(rc),
            }
        }
    }
}

/// The image an exec runs: the file a caller's own walk already opened
/// (execveat's dirfd-relative or no-follow walk, Linux `do_open_execat`),
/// gated and read here, else the one `path` names.
/// # C: O(image) plus a walk when nothing was opened
pub(crate) fn open_exec_target(path: &[u8], opened: Option<vfs::VfsPath>)
    -> Result<(alloc::vec::Vec<u8>, Option<vfs::VfsPath>), i64>
{
    let Some(vp) = opened else { return open_exec_image(path); };
    crate::pathresolve::exec_permission(&vp)?;
    let blob = crate::pathresolve::read_exec_inode(vp.inode()).map_err(|e| -(e.as_i32() as i64))?;
    Ok((blob, Some(vp)))
}

/// How the caller named the image (Linux `alloc_bprm`'s descriptor cases).
#[derive(Clone, Copy, Default)]
pub struct ExecOrigin {
    /// A path through a close-on-exec descriptor: gone once exec closes it.
    pub path_inaccessible: bool,
    /// An empty-path descriptor exec: the task takes the file's own name.
    pub comm_from_dentry: bool,
}

/// One opened executable: its bytes and, once the VFS is up, the path it was
/// opened through (Linux `bprm->file`).
pub(crate) struct ExecImage { pub blob: alloc::vec::Vec<u8>, pub vp: Option<vfs::VfsPath> }

/// A negated errno, as every exec step reports it.
pub(crate) struct ExecErr(pub i64);
impl From<Errno> for ExecErr { fn from(e: Errno) -> Self { Self(-(e.as_i32() as i64)) } }

/// The kernel's services for the rewrite loop: exec opens through the
/// `do_open_execat` gate, and the caller's binfmt_misc handlers.
struct KernelBinprm;
impl elf_load::binprm::BinprmEnv for KernelBinprm {
    type File = ExecImage;
    type Pinned = vfs::VfsPath;
    type Error = ExecErr;
    fn head(&self, file: &ExecImage) -> [u8; elf_load::uapi::BINPRM_BUF_SIZE] {
        let mut buf = [0u8; elf_load::uapi::BINPRM_BUF_SIZE];
        let n = file.blob.len().min(buf.len());
        buf[..n].copy_from_slice(&file.blob[..n]);
        buf
    }
    /// The NT personality is x86-64 only (`31e§1`): no PE is built in elsewhere.
    fn built_in(&self, file: &ExecImage) -> bool {
        cfg!(target_arch = "x86_64") && elf_load::format::pe_x86_64(&file.blob)
    }
    fn open_exec(&mut self, path: &[u8]) -> Result<ExecImage, ExecErr> {
        open_exec_image(path).map(|(blob, vp)| ExecImage { blob, vp }).map_err(ExecErr)
    }
    fn clone_open(&mut self, pinned: &vfs::VfsPath) -> Result<ExecImage, ExecErr> {
        let blob = crate::pathresolve::read_exec_inode(pinned.inode()).map_err(ExecErr::from)?;
        Ok(ExecImage { blob, vp: Some(pinned.clone()) })
    }
    fn misc(&mut self, head: &[u8; elf_load::uapi::BINPRM_BUF_SIZE], interp: &[u8])
        -> Option<elf_load::binprm::MiscRule<vfs::VfsPath>>
    {
        use ::fs::binfmt_misc::uapi::{MISC_FMT_CREDENTIALS, MISC_FMT_OPEN_BINARY, MISC_FMT_PRESERVE_ARGV0};
        let entry = ::fs::binfmt_misc::current_for_exec().search(head, interp)?;
        Some(elf_load::binprm::MiscRule {
            interpreter: entry.interpreter.clone(),
            preserve_argv0: entry.flags & MISC_FMT_PRESERVE_ARGV0 != 0,
            open_binary: entry.flags & MISC_FMT_OPEN_BINARY != 0,
            credentials: entry.flags & MISC_FMT_CREDENTIALS != 0,
            fixed: entry.interp_file.clone(),
        })
    }
}

/// The two probe buffers are one contract: a handler's `offset + size` bound
/// and the bytes exec reads are the same 256.
const _: () = assert!(elf_load::uapi::BINPRM_BUF_SIZE == ::fs::binfmt_misc::uapi::BINPRM_BUF_SIZE);

/// Run the binfmt_misc and `#!` handlers over the image the caller asked
/// for (Linux `exec_binprm`). `filename` stays the name the task takes;
/// the returned file is the native image. # C: O(rewrites × image)
pub(crate) fn exec_binprm(filename: alloc::vec::Vec<u8>, image: ExecImage,
    argv: alloc::vec::Vec<alloc::vec::Vec<u8>>, origin: ExecOrigin)
    -> Result<elf_load::binprm::Binprm<ExecImage>, i64>
{
    let mut bprm = elf_load::binprm::Binprm::new(filename, image, argv, origin.path_inaccessible);
    bprm.comm_from_dentry = origin.comm_from_dentry;
    elf_load::binprm::exec_binprm(&mut bprm, &mut KernelBinprm).map_err(|e| e.0)?;
    Ok(bprm)
}

/// The vnode credentials are computed from: the interpreter, or the binary a
/// `C` handler names (Linux `bprm_creds_from_file`). # C: O(1)
pub(crate) fn cred_file(bprm: &elf_load::binprm::Binprm<ExecImage>) -> Option<&vfs::VfsPath> {
    if bprm.execfd_creds { bprm.executable.as_ref().and_then(|e| e.vp.as_ref()) } else { bprm.file.vp.as_ref() }
}

/// The task's new name (Linux `begin_new_exec`): the last component of what
/// the caller asked for, or the loaded file's own name for a descriptor exec.
/// # C: O(path)
pub(crate) fn exec_comm(bprm: &elf_load::binprm::Binprm<ExecImage>) -> alloc::string::String {
    if bprm.comm_from_dentry {
        if let Some(vp) = bprm.file.vp.as_ref() { return vp.dentry().name(); }
    }
    let name = bprm.filename.rsplit(|b| *b == b'/').next().unwrap_or(&bprm.filename);
    alloc::string::String::from_utf8_lossy(name).into_owned()
}

/// `AT_FLAGS` for the native image. # C: O(1)
pub(crate) fn at_flags(bprm: &elf_load::binprm::Binprm<ExecImage>) -> u64 {
    if bprm.preserve_argv0 { elf_load::uapi::AT_FLAGS_PRESERVE_ARGV0 } else { 0 }
}

/// Open the binary an open-binary handler hands its interpreter, before the
/// point of no return so a failure is still reportable. # C: O(1)
pub(crate) fn open_execfd(bprm: &elf_load::binprm::Binprm<ExecImage>) -> Result<Option<vfs::FileRef>, i64> {
    if !bprm.have_execfd { return Ok(None); }
    let vp = bprm.executable.as_ref().and_then(|e| e.vp.as_ref()).ok_or(-(Errno::Enoexec.as_i32() as i64))?;
    image_file(vp).map(Some)
}

/// Install the binary's descriptor after close-on-exec ran, without
/// close-on-exec itself, and report its number for `AT_EXECFD`. # C: O(fds)
pub(crate) fn install_execfd(cur: &sched::Task, file: Option<vfs::FileRef>) -> Result<Option<u32>, i64> {
    let Some(file) = file else { return Ok(None) };
    // SAFETY: `cur` is the task performing this execve and execve is the sole
    // fd-table mutator for it; the table was unshared just before this call.
    let fdt = unsafe { cur.fd_table_ref() }.cloned().ok_or(-(Errno::Emfile.as_i32() as i64))?;
    let (limit, _) = cur.rlimit(sched::rlimit::rlim::NOFILE);
    fdt.alloc_limit(file, limit as usize).map(|fd| Some(fd as u32)).map_err(crate::namei_common::errno_from_vfs)
}

/// The file an exec image was read from, as the ELF loader wants it: Linux
/// `bprm->file`, which becomes `vma->vm_file` on every PT_LOAD the loader maps
/// out of it, so the program's own text and data are file-backed mappings
/// rather than private memory with nothing behind them.
/// # C: O(1)
pub(crate) fn image_backing(vp: &vfs::VfsPath) -> Result<alloc::sync::Arc<dyn vmm::FileBacking>, i64> {
    let file = image_file(vp)?;
    let path = file.dentry().dentry_path(None);
    Ok(crate::mmap_file::InodeFileBacking::new(file, path.into_bytes()).map_err(crate::namei_common::errno_from_vfs)?)
}

/// A read-only open of an image file under the caller's credentials.
/// # C: O(1)
pub(crate) fn image_file(vp: &vfs::VfsPath) -> Result<vfs::FileRef, i64> {
    let cred = sched::live::current().and_then(|task| crate::pathresolve::file_cred_for(task))
        .ok_or(-(Errno::Eacces.as_i32() as i64))?;
    vfs::file::open_file_path(vp, vfs::OpenFlags::O_RDONLY, cred, None).map_err(crate::namei_common::errno_from_vfs)
}

/// Open the pathname a PT_INTERP names through the same `do_open_execat` gate
/// the exec image went through, and hand back its bytes together with its file.
/// `None` leaves the loader on its boot-time rootfs reader, which resolves no
/// inode and therefore yields no file.
/// # C: O(components) + O(size/PAGE)
pub(crate) fn open_interp(path: &[u8]) -> Option<elf_load::InterpImage> {
    const ELF_INTERP_PREFIX_BYTES: usize = 64 * 1024;
    let vp = crate::pathresolve::open_exec_path(path).ok()?;
    let dev = vp.inode().fsid();
    let file = image_backing(&vp).ok()?;
    let size = usize::try_from(file.size_hint()).ok()?;
    let len = size.min(ELF_INTERP_PREFIX_BYTES);
    let mut blob = alloc::vec::Vec::new();
    blob.try_reserve_exact(len).ok()?;
    blob.resize(len, 0);
    let mut done = 0usize;
    while done < len {
        let n = file.read_at(done as u64, &mut blob[done..]).ok()?;
        if n == 0 { return None; }
        done += n;
    }
    Some(elf_load::InterpImage { blob, file: Some(file), dev })
}

/// Aggregate payload ceiling enforced by this argument-vector reader.
const ARG_MAX_BYTES: usize = 128 * 1024;
/// Pointers walked in one argv/envp array before the walk is refused.
const ARG_MAX_ENTRIES: usize = 1024;
/// Per-string limit including the terminating NUL for both argv and envp.
const ARG_MAX_STR: u64 = 32 * hal::PAGE_SIZE_BYTES;

/// Walk one NULL-terminated user array of string pointers (argv or envp) and
/// copy every string it names into kernel storage, accumulating the shared byte
/// budget. User-memory faults remain `EFAULT`; only an exceeded argument bound
/// is `E2BIG`. A NULL array is an empty vector, not an error.
///
/// One copy for both architectures. It was two identical closures, which is how
/// a fix to one of them silently misses the other — and this walk is on every
/// exec, so a fault here is a fault the whole system takes.
///
/// Every read goes through the exception-table reader: the array entries and
/// the strings they point at are both user memory whose mapping the caller
/// controls, and a raw dereference of an in-range unmapped pointer faults the
/// kernel rather than answering the caller.
/// # C: O(entries * ARG_MAX_STR)
pub(crate) fn read_user_string_vector(
    uva: u64,
    out: &mut alloc::vec::Vec<alloc::vec::Vec<u8>>,
    total: &mut usize,
) -> Result<(), Errno> {
    if uva == 0 { return Ok(()); }
    for i in 0..ARG_MAX_ENTRIES {
        let mut w = [0u8; 8];
        let at = uva.checked_add((i as u64) * 8).ok_or(Errno::Efault)?;
        uaccess::copy_from_user(&mut w, at)?;
        let s = u64::from_ne_bytes(w);
        if s == 0 { return Ok(()); }
        let buf = uaccess::strncpy_from_user(s, ARG_MAX_STR)?;
        if buf.len() as u64 >= ARG_MAX_STR { return Err(Errno::E2big); }
        *total = (*total).checked_add(buf.len()).ok_or(Errno::E2big)?;
        if *total > ARG_MAX_BYTES { return Err(Errno::E2big); }
        out.try_reserve(1).map_err(|_| Errno::Enomem)?;
        out.push(buf);
    }
    Err(Errno::E2big)
}
