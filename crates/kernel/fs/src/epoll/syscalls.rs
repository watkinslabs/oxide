use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use super::{
    epoll_inode_of, make_epoll_inode, EpItem, EPOLL_CTL_ADD,
    EPOLL_CTL_DEL, EPOLL_CTL_MOD, EPOLL_EVENT_SIZE,
    NEXT_SUB_ID,
};
use super::policy::{ctl_precheck, op_has_event, CtlTarget};
use super::scan::{scan_once, validate_events_out};
use crate::userbuf::validate_user_buf;

#[cfg(all(target_os = "oxide-kernel", feature = "debug-fdlife"))]
fn trace_ebadf(cur: &sched::Task, fdt: &vfs::FdTable, epfd: i32, op: i32, fd: i32, missing: &'static [u8]) {
    klog::write_raw(b"[EPBADF pid="); klog::write_dec_u64(cur.security.vtgid.load(Ordering::Acquire) as u64);
    klog::write_raw(b" table="); klog::write_hex_u64(fdt as *const vfs::FdTable as u64);
    klog::write_raw(b" epfd="); klog::write_dec_u64(epfd as u32 as u64);
    klog::write_raw(b" op="); klog::write_dec_u64(op as u32 as u64);
    klog::write_raw(b" fd="); klog::write_dec_u64(fd as u32 as u64);
    klog::write_raw(b" missing="); klog::write_raw(missing);
    klog::write_raw(b" live=");
    for live in fdt.live_fds() { klog::write_dec_u64(live as u64); klog::write_raw(b","); }
    klog::write_raw(b"]\n");
    vfs::fdtable::debug::dump(fdt);
}

/// `sys_epoll_create(size)`. # C: O(N_fds)
pub fn sys_epoll_create(args: &syscall::SyscallArgs) -> i64 {
    use syscall::errno::Errno;
    let size = args.a0 as i32;
    if size <= 0 { return -(Errno::Einval.as_i32() as i64); }
    sys_epoll_create_common(0)
}

/// `sys_epoll_create1(flags)`. # C: O(N_fds)
pub fn sys_epoll_create1(args: &syscall::SyscallArgs) -> i64 {
    sys_epoll_create_common(args.a0)
}

fn sys_epoll_create_common(flags: u64) -> i64 {
    use syscall::errno::Errno;
    use vfs::{File, OpenFlags};
    const EPOLL_CLOEXEC: u64 = OpenFlags::O_CLOEXEC.bits() as u64;
    if flags & !EPOLL_CLOEXEC != 0 { return -(Errno::Einval.as_i32() as i64); }
    let cur = match sched::current() {
        Some(c) => c, None => return -(Errno::Ebadf.as_i32() as i64),
    };
    // SAFETY: running task on this CPU; preempt-off; sole reader of fd_table slot.
    let fdt = match unsafe { cur.fd_table_ref() } {
        Some(t) => t.clone(), None => return -(Errno::Ebadf.as_i32() as i64),
    };
    let inode = make_epoll_inode();
    let dentry = vfs::dcache::d_alloc_pseudo("[eventpoll]", Arc::clone(&inode), &crate::anon_dname::ANON_INODE_OPS);
    let file = File::new(inode, dentry, OpenFlags::O_RDWR);
    match fdt.alloc_limit(file, cur.nofile_soft()) {
        Ok(fd) => {
            if (flags & EPOLL_CLOEXEC) != 0 { let _ = fdt.set_cloexec(fd, true); }
            fd as i64
        }
        Err(e) => -(e as i64),
    }
}

/// `sys_epoll_ctl(epfd, op, fd, event*)`. # C: O(N_entries)
pub fn sys_epoll_ctl(args: &syscall::SyscallArgs) -> i64 {
    use syscall::errno::Errno;
    let epfd = args.a0 as i32;
    let op   = args.a1 as i32;
    let fd   = args.a2 as i32;
    let evp  = args.a3;
    let cur = match sched::current() {
        Some(c) => c, None => return -(Errno::Ebadf.as_i32() as i64),
    };
    // SAFETY: running task on this CPU; preempt-off; sole reader of fd_table slot.
    let fdt = match unsafe { cur.fd_table_ref() } {
        Some(t) => t.clone(), None => return -(Errno::Ebadf.as_i32() as i64),
    };
    // Linux `SYSCALL_DEFINE4(epoll_ctl)` copies the user `epoll_event` in
    // BEFORE either fd is resolved, so a bad `event` pointer reports EFAULT
    // even against a bad `epfd`/`fd`; `do_epoll_ctl` then resolves `epfd`
    // then `fd` (both EBADF) before any EINVAL check runs.
    let (events, data) = if !op_has_event(op) {
        (0u32, 0u64)
    } else {
        if let Err(rv) = validate_user_buf(evp, EPOLL_EVENT_SIZE as u64, 1) { return rv; }
        let mut raw = [0u8; EPOLL_EVENT_SIZE];
        if uaccess::copy_from_user(&mut raw, evp).is_err() {
            return -(Errno::Efault.as_i32() as i64);
        }
        super::scan::decode_epoll_event(&raw)
    };
    let epfile = match fdt.get(epfd) {
        Ok(f) => f,
        Err(_) => {
            #[cfg(all(target_os = "oxide-kernel", feature = "debug-fdlife"))]
            trace_ebadf(cur, &fdt, epfd, op, fd, b"epfd");
            return -(Errno::Ebadf.as_i32() as i64);
        }
    };
    let target_file = match fdt.get(fd) {
        Ok(f) => f,
        Err(_) => {
            #[cfg(all(target_os = "oxide-kernel", feature = "debug-fdlife"))]
            trace_ebadf(cur, &fdt, epfd, op, fd, b"target");
            return -(Errno::Ebadf.as_i32() as i64);
        }
    };
    let ep_opt = epoll_inode_of(&epfile);
    let target_ep = epoll_inode_of(&target_file);
    let target = CtlTarget {
        can_poll: target_file.can_poll(),
        is_epoll: target_ep.is_some(),
        is_self:  vfs::FileRef::ptr_eq(&target_file, &epfile),
    };
    let may_block_suspend = cur.has_cap(sched::cap::BLOCK_SUSPEND);
    let events = match ctl_precheck(op, ep_opt.is_some(), target, events, may_block_suspend) {
        Ok(e) => e,
        Err(e) => return -(e.as_i32() as i64),
    };
    let ep = match ep_opt { Some(i) => i, None => return -(Errno::Einval.as_i32() as i64) };
    match op {
        EPOLL_CTL_ADD => {
            if let Some(child) = target_ep.as_ref() {
                if !super::nest::loop_check(&ep, child) {
                    return -(Errno::Eloop.as_i32() as i64);
                }
            }
            let mut entries = ep.entries.lock();
            if entries.iter().any(|e| e.fd == fd && e.file_is(&target_file)) {
                return -(Errno::Eexist.as_i32() as i64);
            }
            #[cfg(all(target_os = "oxide-kernel", feature = "debug-syscost"))]
            {
                let target = sched::current().map(|c| {
                    c.security.creds.euid.load(Ordering::Acquire) == 1000
                        || c.with_exe_path(|p| p.map(|s| s.contains("dbus-broker")).unwrap_or(false))
                }).unwrap_or(false);
                if target {
                    klog::write_raw(b"[EPADD tid=");
                    klog::write_dec_u64(sched::current().map(|c| c.tid as u64).unwrap_or(0));
                    klog::write_raw(b" fd="); klog::write_dec_u64(fd as u64);
                    klog::write_raw(b" ino="); klog::write_hex_u64(target_file.inode().ino());
                    klog::write_raw(b" ev="); klog::write_hex_u64(events as u64);
                    klog::write_raw(b"]\n");
                }
            }
            // `ep_alloc_epitem`: the per-user interest budget is charged
            // BEFORE the item exists, so a user at the ceiling gets ENOSPC
            // rather than an interest the accounting never saw.
            if !vfs::epoll_limits::charge_watch(ep.owner_uid) {
                return -(Errno::Enospc.as_i32() as i64);
            }
            let sub_id = NEXT_SUB_ID.fetch_add(1, Ordering::Relaxed);
            let poll_source = target_file.poll_subscribers();
            let item = EpItem::new(&ep, fd, sub_id, events, data, target_file.clone(), poll_source);
            ep.reserve_ready_for(entries.len() + 1);
            #[cfg(feature = "debug-epoll")]
            if super::diag_slot() {
                klog::write_raw(b"[EPADD pid="); klog::write_dec_u64(cur.security.vtgid.load(Ordering::Acquire) as u64);
                klog::write_raw(b" ep="); klog::write_dec_u64(ep.id as u64);
                klog::write_raw(b" fd="); klog::write_dec_u64(fd as u64);
                klog::write_raw(b" ino="); klog::write_hex_u64(target_file.inode().ino());
                klog::write_raw(b" ev="); klog::write_hex_u64(events as u64);
                klog::write_raw(b"]\n");
            }
            entries.push(Arc::clone(&item));
            target_file.epoll_link(sub_id, item.file_link());
            if let Some(subs) = item.poll_source.as_ref() {
                if events & super::EPOLLEXCLUSIVE != 0 { subs.subscribe_exclusive(sub_id, item.callback(), events); }
                else { subs.subscribe_mask(sub_id, item.callback(), events); }
            }
            if item.ready(events) != 0 { EpItem::queue(&item, true); }
            0
        }
        EPOLL_CTL_MOD => {
            let entries = ep.entries.lock();
            let item = entries.iter()
                .find(|e| e.fd == fd && e.file_is(&target_file)).cloned();
            let Some(item) = item else { return -(Errno::Enoent.as_i32() as i64); };
            {
                let mut state = item.state.lock();
                if state.events & super::EPOLLEXCLUSIVE != 0 {
                    return -(Errno::Einval.as_i32() as i64);
                }
                state.events = events;
                state.data = data;
                state.armed = true;
            }
            if let Some(subs) = item.poll_source.as_ref() {
                subs.subscribe_mask(item.sub_id, item.callback(), events);
            }
            if item.ready(events) != 0 { EpItem::queue(&item, true); }
            0
        }
        EPOLL_CTL_DEL => {
            let entries = ep.entries.lock();
            let item = entries.iter()
                .find(|e| e.fd == fd && e.file_is(&target_file)).cloned();
            let Some(item) = item else { return -(Errno::Enoent.as_i32() as i64); };
            drop(entries);
            EpItem::detach(&item);
            0
        }
        _ => -(Errno::Einval.as_i32() as i64),
    }
}


/// `sys_epoll_wait(epfd, events*, maxevents, timeout)`. # C: O(N_entries)
pub fn sys_epoll_wait(args: &syscall::SyscallArgs) -> i64 {
    let timeout = args.a3 as i32;
    let timeout_ns = if timeout < 0 { None } else { Some((timeout as u64).saturating_mul(1_000_000)) };
    sys_epoll_wait_timeout(args, timeout_ns)
}

/// `sys_epoll_pwait(epfd, events*, maxevents, timeout_ms, sigmask, sigsetsize)`.
pub fn sys_epoll_pwait(args: &syscall::SyscallArgs) -> i64 {
    let timeout = args.a3 as i32;
    let timeout_ns = if timeout < 0 { None } else { Some((timeout as u64).saturating_mul(1_000_000)) };
    sys_epoll_wait_sigmask(args, timeout_ns, args.a4, args.a5)
}

/// `struct __kernel_timespec` byte length — identical on both arches.
const TIMESPEC_BYTES: u64 = 16;
/// `tv_nsec` offset inside it.
const TIMESPEC_NSEC_OFF: u64 = 8;

/// `sys_epoll_pwait2(epfd, events*, maxevents, timeout*, sigmask, sigsetsize)`.
pub fn sys_epoll_pwait2(args: &syscall::SyscallArgs) -> i64 {
    use syscall::errno::Errno;
    let timeout_ns = if args.a3 == 0 {
        None
    } else {
        if let Err(rv) = validate_user_buf(args.a3, TIMESPEC_BYTES, 1) { return rv; }
        let mut raw = [0u8; TIMESPEC_BYTES as usize];
        if uaccess::copy_from_user(&mut raw, args.a3).is_err() {
            return -(Errno::Efault.as_i32() as i64);
        }
        let word = |i: usize| i64::from_ne_bytes(raw[i * 8..i * 8 + 8].try_into().expect("8 of 16"));
        let (sec, nsec) = (word(0), word(TIMESPEC_NSEC_OFF as usize / 8));
        // `ktime_set`-clamped decode: a huge-but-valid tv_sec clamps to
        // KTIME_MAX_NS instead of an unbounded relative timeout.
        match syscall::time::timespec_to_ns(sec, nsec) {
            Ok(ns) => Some(ns),
            Err(_) => return -(Errno::Einval.as_i32() as i64),
        }
    };
    sys_epoll_wait_sigmask(args, timeout_ns, args.a4, args.a5)
}

/// `do_epoll_pwait`: `set_user_sigmask` — install the caller's temporary mask
/// with `TIF_RESTORE_SIGMASK` armed — then wait, then
/// `restore_saved_sigmask_unless(error == -EINTR)`.
///
/// The armed flag is what makes the interrupted case correct: an interrupted
/// wait KEEPS the temporary mask so the handler runs under it and
/// `rt_sigreturn` drops back to the caller's original mask. Restoring the
/// original mask immediately on return — before any handler dispatch — is the
/// exact race `epoll_pwait` exists to close, because a signal the caller
/// blocked for the duration of the wait would then be delivered under the
/// caller's own mask instead. # C: O(1) + wait
fn sys_epoll_wait_sigmask(args: &syscall::SyscallArgs, timeout_ns: Option<u64>, sigmask_ptr: u64, sigsetsize: u64) -> i64 {
    use syscall::errno::Errno;
    if sigmask_ptr == 0 { return sys_epoll_wait_timeout(args, timeout_ns); }
    if sigsetsize != syscall::sigset::SIGSET_BYTES { return -(Errno::Einval.as_i32() as i64); }
    if let Err(rv) = validate_user_buf(sigmask_ptr, syscall::sigset::SIGSET_BYTES, 1) { return rv; }
    let cur = match sched::current() {
        Some(c) => c, None => return -(Errno::Ebadf.as_i32() as i64),
    };
    let mut raw_mask = [0u8; syscall::sigset::SIGSET_BYTES as usize];
    if uaccess::copy_from_user(&mut raw_mask, sigmask_ptr).is_err() {
        return -(Errno::Efault.as_i32() as i64);
    }
    let new_mask = u64::from_ne_bytes(raw_mask);
    cur.arm_saved_sigmask(new_mask);
    let rv = sys_epoll_wait_timeout(args, timeout_ns);
    if rv != -(Errno::Eintr.as_i32() as i64) { cur.restore_saved_sigmask(); }
    rv
}

fn sys_epoll_wait_timeout(args: &syscall::SyscallArgs, timeout_ns: Option<u64>) -> i64 {
    use syscall::errno::Errno;
    let epfd = args.a0 as i32;
    let evp  = args.a1;
    let maxevents = args.a2 as i32;
    let cur = match sched::current() {
        Some(c) => c, None => return -(Errno::Ebadf.as_i32() as i64),
    };
    // SAFETY: running task on this CPU; preempt-off; sole reader of fd_table slot.
    let fdt = match unsafe { cur.fd_table_ref() } {
        Some(t) => t.clone(), None => return -(Errno::Ebadf.as_i32() as i64),
    };
    // Linux `do_epoll_wait`: `CLASS(fd, f)(epfd)` (EBADF) precedes
    // `ep_check_params` (maxevents range EINVAL, buffer EFAULT, is-epoll
    // EINVAL) — match that precedence for multi-error-condition callers.
    let epfile = match fdt.get(epfd) {
        Ok(f) => f, Err(_) => return -(Errno::Ebadf.as_i32() as i64),
    };
    if maxevents <= 0 || maxevents > super::EP_MAX_EVENTS { return -(Errno::Einval.as_i32() as i64); }
    if let Err(rv) = validate_events_out(evp, maxevents) { return rv; }
    let ep = match epoll_inode_of(&epfile) {
        Some(i) => i, None => return -(Errno::Einval.as_i32() as i64),
    };
    #[cfg(feature = "debug-epoll")]
    if super::diag_slot() {
        klog::write_raw(b"[EPWAIT pid="); klog::write_dec_u64(cur.security.vtgid.load(Ordering::Acquire) as u64);
        klog::write_raw(b" ep="); klog::write_dec_u64(ep.id as u64);
        klog::write_raw(b" fd="); klog::write_dec_u64(epfd as u64);
        klog::write_raw(b" to="); klog::write_hex_u64(timeout_ns.unwrap_or(u64::MAX));
        klog::write_raw(b"]\n");
    }
    ep.rescan_levels();
    // A negative scan is the copy-out EFAULT; a zero with a zero timeout is the
    // poll that found nothing. Either way the wait loop is not entered.
    let out = scan_once(&ep, evp, maxevents);
    if out != 0 || timeout_ns == Some(0) { return out; }
    #[cfg(target_os = "oxide-kernel")]
    {
        let now = super::monotonic_ns;
        let deadline_ns = timeout_ns.map(|ns| now().saturating_add(ns));
        #[cfg(feature = "debug-wakelat")]
        let wl_start = now();
        #[cfg(feature = "debug-wakelat")]
        let wl_tid = sched::current().map(|c| c.tid).unwrap_or(0);
        loop {
            let observed_global = super::GLOBAL_EPOLL_GEN.load(Ordering::Acquire);
            let current_ns = now();
            // Whoever is still looping names any OTHER epoll that is parked on
            // a ready interest; the stuck one cannot report itself.
            #[cfg(feature = "debug-epoll")]
            super::sweep_stuck_epolls(current_ns);
            ep.queue_expired_deadlines(current_ns);
            ep.rescan_levels();
            let out2 = scan_once(&ep, evp, maxevents);
            if out2 != 0 {
                #[cfg(feature = "debug-epoll")]
                if super::diag_slot() {
                    klog::write_raw(b"[EPRDY ep="); klog::write_dec_u64(ep.id as u64);
                    klog::write_raw(b" n="); klog::write_dec_u64(out2 as u64);
                    klog::write_raw(b"]\n");
                }
                #[cfg(feature = "debug-wakelat")]
                sched::live::wakelat::note_blocked(
                    wl_tid, sched::live::wakelat::KIND_EPOLL,
                    now().saturating_sub(wl_start), out2 as u64);
                return out2;
            }
            if let Some(d) = deadline_ns {
                if current_ns >= d { return 0; }
            }
            if interruptible_work_pending() { return -(Errno::Eintr.as_i32() as i64); }
            #[cfg(feature = "debug-wakelat")]
            sched::live::wakelat::note_wait(wl_tid, sched::live::wakelat::KIND_EPOLL);
            let park_dl = match (deadline_ns, ep.next_poll_deadline()) {
                (Some(a), Some(b)) => core::cmp::min(a, b),
                (Some(a), None) | (None, Some(a)) => a,
                (None, None) => 0,
            };
            // SAFETY: process context; prepare_park marks current Sleeping while
            // holding the ready lock shared with source callbacks and broadcasts.
            if unsafe { ep.prepare_park(observed_global, park_dl) } {
                #[cfg(feature = "debug-epoll")]
                if super::diag_slot() {
                    klog::write_raw(b"[EPPARK ep="); klog::write_dec_u64(ep.id as u64);
                    klog::write_raw(b" dl="); klog::write_hex_u64(park_dl);
                    klog::write_raw(b"]\n");
                }
                // Catch a signal published just before Sleeping was installed;
                // later signals observe Sleeping and wake through the scheduler.
                if interruptible_work_pending() { ep.waiters.wake_all(); }
                // SAFETY: prepare_park installed this task on ep.waiters.
                unsafe { sched::live::park_yield(); }
                #[cfg(feature = "debug-epoll")]
                if super::diag_slot() {
                    klog::write_raw(b"[EPWAKE ep="); klog::write_dec_u64(ep.id as u64);
                    klog::write_raw(b"]\n");
                }
            }
        }
    }
    #[cfg(not(target_os = "oxide-kernel"))]
    {
        0
    }
}

#[cfg(target_os = "oxide-kernel")]
fn interruptible_work_pending() -> bool { sched::live::interruptible_work_pending_self() }
