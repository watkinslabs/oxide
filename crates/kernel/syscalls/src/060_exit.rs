// 060 exit / 231 exit_group — the ABI shims plus Linux's `do_group_exit` /
// `do_exit` split (docs/53 §0). All decision logic lives in `sched::exit`
// (hosted-tested); this file only sequences the teardown.
#![cfg(target_os = "oxide-kernel")]

use sched::exit::status;
use syscall::SyscallArgs;

/// `sys_exit_group(2)` (slot 231). Linux
/// `SYSCALL_DEFINE1(exit_group)` → `do_group_exit((error_code & 0xff) << 8)`.
/// # SAFETY: dispatch ctx on task's syscall kstack, IRQs enabled.
/// # C: O(N_threads) + O(log N)
pub fn sys_exit_group(args: &SyscallArgs) -> i64 {
    do_group_exit(status::from_exit_code(args.a0))
}

/// `sys_exit(2)` (slot 60). Linux `SYSCALL_DEFINE1(exit)` →
/// `do_exit((error_code & 0xff) << 8)`: only the CALLING thread dies, which is
/// what `pthread_exit` needs; the thread group survives.
/// # SAFETY: dispatch ctx on task's syscall kstack, IRQs enabled.
/// # C: O(log N) + O(1)
pub fn sys_exit(args: &SyscallArgs) -> i64 {
    do_exit(status::from_exit_code(args.a0))
}

/// Linux `do_group_exit`: take down every thread in the
/// group. Called by `exit_group(2)` AND by the fatal-signal path, so the
/// `SIGNAL_GROUP_EXIT` latch is the single arbiter of the code the whole
/// process reports.
///
/// The latch is what makes `exit_group(N)` from a NON-leader thread report
/// `N`: the leader dies from the SIGKILL `zap_other_threads` posts, re-enters
/// here with `killed_status(SIGKILL)`, loses the latch, and exits with `N`.
/// Before the latch existed the parent's `waitpid` saw `WIFSIGNALED` /
/// `SIGKILL` for every multi-threaded `exit_group`, and a fatal `SIGSEGV` in a
/// worker thread was reported as `SIGKILL`.
/// # SAFETY: dispatch ctx on task's syscall kstack, IRQs enabled.
/// # C: O(N_threads) + O(log N)
pub fn do_group_exit(requested: i32) -> i64 {
    let decision = match sched::live::current() {
        Some(cur) => {
            sched::timers::clear_process_timers(cur);
            cur.thread_group.group_exit(requested)
        }
        None => sched::exit::group::arbitrate(None, requested),
    };
    if decision.zap { sched::live::zap_other_threads(); }
    do_exit(decision.status)
}

/// Linux `do_exit`: mark Zombie, publish the exit status, tear the task's
/// resources down in Linux's order, notify the parent, schedule away.
/// `status` is already in `sched::exit::status`' internal encoding.
/// # SAFETY: dispatch ctx on task's syscall kstack, IRQs enabled.
/// # C: O(N_tasks) reparent + O(log N) schedule
pub fn do_exit(status: i32) -> i64 {
    use core::sync::atomic::Ordering;
    // Linux `do_exit`: `ptrace_event(PTRACE_EVENT_EXIT, code)` is the FIRST
    // thing after the group-exit arbitration, before any resource is torn
    // down — that is the whole point of the event, a tracer inspecting a task
    // that is about to die while its mm, fds and registers are still intact.
    // The message is the exit code as `wait` will report it.
    crate::ptrace::stop::ptrace_event(crate::s101_ptrace_uapi::EVENT_EXIT, status as u32 as u64);
    // No runqueue (arm direct drop_to_el0 pre-P2-13e): nothing
    // to Zombie. Pre-P2-22 fallthrough behavior.
    if sched::live::global().is_none() {
        return 0;
    }
    if let Some(task) = sched::live::current() {
        {
            task.debug_check_canary("sys_exit_current");
            task.nt_exception.clear();
            crate::nt_window::cleanup_thread_at_exit(task);
            crate::nt_native_thread::cleanup_at_exit(task);
            sched::cpustat::settle_current_runtime();
            if task.thread_group.is_single_member() {
                sched::timers::clear_process_timers(task);
            }
            // DIAG (debug-watchdog): a non-zero exit dumps the task's recent
            // syscalls so a service's status=1/FAILURE shows its failing call.
            let comm = task.comm();
            sched::diag::dump_exit_recent(&comm, status::exit_code(status) as u64);
            // DIAG (debug-cgroup): a non-zero exit dumps the task's cgroup v2
            // path. logind's GetSessionByPID / sd_pid_get_session resolve a pid's
            // session from its `session-cN.scope` cgroup element; if a greeter
            // payload (gnome-shell) exits non-zero with a `user@NNN.service`
            // cgroup instead of `session-cN.scope`, it escaped its session scope
            // → NoSessionForPID → "Failed to find any matching session".
            #[cfg(feature = "debug-cgroup")]
            if status != 0 {
                klog::write_raw(b"[EXITCG tid=");
                klog::write_dec_u64(task.tid as u64);
                klog::write_raw(b" ");
                klog::write_raw(comm.as_bytes());
                klog::write_raw(b"] ");
                let cg = cgroup::cgroup_path_of(task.tid as u64);
                klog::write_raw(cg.as_bytes());
                klog::write_raw(b"\n");
            }
            // DIAG (debug-atexit): exit(127) = ld.so died on garbage mapped
            // content — verify every non-writable file-backed page against
            // the page cache while the mapping is still live ([MAPDIFF]).
            #[cfg(all(target_arch = "x86_64", feature = "debug-atexit"))]
            if status::exit_code(status) == 127 { pmm::user_as::diag_verify_file_pages(); }
            // Linux `synchronize_group_exit`: the last thread of a group that
            // nobody group-exited still publishes its own code through
            // `group_exit_code`, so a plain `exit(2)` and an `exit_group(2)`
            // reach `wait_task_zombie` by the same route.
            task.thread_group.latch_final_exit(status);
            // NT exit codes settle before the thread object completes.
            sched::nt_exit::thread_exiting(task, status::exit_code(status) as u32);
            // A debugged process reports the exit: the process's from the last
            // member to pass this point (threads killed together each pass it
            // once), the thread's otherwise. Every exiting task counts.
            let last = task.thread_group.exit_report_last();
            if task.is_nt_personality() && (last || !task.nt_native_thread.lock().system_thread()) {
                if let Some(arc) = sched::registry::lookup(task.tid) {
                    let code = task.nt_termination.exit_code.get().unwrap_or(0);
                    let data = if last { sched::nt_object::DebugData::ExitProcess { code } }
                        else { sched::nt_object::DebugData::ExitThread { code } };
                    crate::nt_debug_object::report(&arc, data);
                }
            }
            // Linux `do_exit`: `tsk->exit_code = code`, where `code` is
            // whatever `do_group_exit` arbitrated — never the raw argument of
            // a losing caller.
            task.exit_status.store(status, Ordering::Release);
            // Linux `do_exit`: the last thread of global init dying is
            // unrecoverable; a pid-namespace init takes only its namespace.
            init_exit_check(task);
            // Linux `exit_ptrace(tracer, &dead)`: a dying TRACER detaches every
            // task it traces, killing first the ones whose link carries
            // PTRACE_O_EXITKILL. Without it a tracee stays attached to a tid
            // that no longer exists — `ptrace_check_attach` then answers ESRCH
            // for every request and a tracee parked in a ptrace stop can never
            // be resumed by anyone.
            crate::ptrace::stop::exit_ptrace(task.tid);
            // Yama `yama_task_free`: drop every PR_SET_PTRACER relation naming
            // this task, so a recycled tid cannot inherit its exemption.
            sched::yama::task_free(task.tid);
            sched::live::vfork_done(task); // F156 vfork: clear + wake parent
            // cgroup v2 (`26§4`): drop the exiting task from its
            // cgroup so cgroup.procs / cgroup.events `populated`
            // reflect reality — systemd keys service liveness on it.
            sched::cgroup::exit_task(task);
            sched::task_work::run(task);
            // Linux `do_exit` -> `acct_collect()` + `acct_process()`: BSD
            // process accounting appends one `acct_v3` record per exit. Runs
            // while the mm and fd table are still attached (the RSS figure and
            // the accounting file both need them) and before the parent is
            // notified, exactly as Linux orders it.
            crate::acct_exit::acct_process_current(task, status);
            // F205: drop the exiting task's fd_table Arc reference
            // BEFORE waking the parent. Linux closes a process's
            // open files at exit (do_exit → exit_files → put_files_struct);
            // without this, every File in the table stays alive until
            // the parent reaps via wait4. That breaks pipe POLL_HUP
            // propagation — the shell child's stdout-pipe-write-end
            // File doesn't drop, pipe_close_hook doesn't fire,
            // writers stays > 0, dropbear's select on the read end
            // never reports POLL_HUP, and CHANNEL_EOF never goes
            // out. The bug was load-bearing on aarch64 because
            // dropbear-aarch64 keeps SIGCHLD masked across pselect
            // (musl maps select(2) → pselect6 with sigmask=NULL),
            // so the SIGCHLD-handler-driven reap path that papers
            // over the leak on x86 can't run on arm. Dropping here
            // makes the close-on-exit semantic uniform across the
            // signal-delivery vs poll-driven wake paths.
            debug_ssh! {
                klog::write_raw(b"[INFO]  ssh-trace: sys_exit tid=");
                klog::write_dec_u64(task.tid as u64);
                klog::write_raw(b" drop_fd_table\n");
            }
            // F242: CLONE_CHILD_CLEARTID — Linux do_exit clears the
            // user-pointed-to tid + FUTEX_WAKEs anyone parked there.
            // pthread_join uses this exact mechanism; without it,
            // joining threads hang forever.
            let ctid = task.clear_child_tid.load(Ordering::Acquire);
            // Best-effort, like Linux do_exit's `put_user(0, tidptr)`: the write
            // must NOT fault the kernel if the page is unmapped. A range check
            // (< USER_VA_END) is insufficient — a threaded runtime (Go/musl)
            // can free a thread's stack/TLS before exit, leaving clear_child_tid
            // pointing at an UNMAPPED page → a raw write there #PF'd the kernel
            // (crashed every threaded app on exit). Validate the writable VMA
            // first; skip silently if gone (Linux's put_user fault is ignored).
            if ctid != 0 && crate::userbuf::validate_user_buf_writable(ctid, 4, 4).is_ok() {
                // Best-effort like Linux's put_user(0, tidptr): a fault here
                // (page unmapped/swapped between the check above and now) is
                // silently ignored, same as the range-checked path used to be.
                let _ = crate::user_mem::put_i32(ctid, 0);
                // FUTEX_WAKE | PRIVATE: clear_child_tid / pthread_join is
                // process-private, so it must key on (mm,va) to match the
                // joining thread's private FUTEX_WAIT.
                let _ = ipc::live::futex::dispatch(
                    ctid, 1 | ipc::live::futex::FUTEX_PRIVATE_FLAG, 1);
                task.clear_child_tid.store(0, Ordering::Release);
            }
            // Robust-futex recovery (Linux do_exit -> exit_robust_list): a
            // thread dying while holding a robust mutex must mark it
            // FUTEX_OWNER_DIED and wake a waiter, or a peer blocked on that lock
            // hangs forever (boot wedge: init parks in waitid behind a service
            // stuck on a dead owner's mutex). MUST run while the dying task's mm
            // is still mapped (before replace_mm below).
            let rl = task.security.robust_list_head.load(Ordering::Acquire);
            if rl != 0 {
                let vt = task.security.vtid.load(Ordering::Acquire);
                let owner_tid = if vt != 0 { vt } else { task.tid };
                ipc::live::futex::exit_robust_list(rl, owner_tid);
            }
            // PI-futex ownership handoff (Linux do_exit -> exit_pi_state_list).
            // Runs for EVERY dying thread, robust list or not: the kernel's own
            // PI ownership records are what release a PTHREAD_PRIO_INHERIT
            // mutex to the next waiter with FUTEX_OWNER_DIED. Same mm-still-
            // mapped requirement as the robust walk above.
            ipc::live::futex::exit_pi_state_list(task);
            // NT mutants this thread still owns are abandoned (the next
            // acquirer takes them with an abandoned-wait status instead of
            // blocking forever on a dead owner) and its pending NT I/O is
            // cancelled.
            sched::nt_object::nt_thread_exited(&task);
            // SysV SEM_UNDO recovery (Linux do_exit -> exit_sem): this task
            // drops its reference on the adjustment list, and the adjustments
            // are applied only when the LAST holder does. Unconditional, and
            // NOT gated on the thread group: what shares the list is
            // CLONE_SYSVSEM, so the refcount — not the group — is what decides
            // whether a pthread_exit may release semaphores. Gating on the
            // group instead lost the adjustments of a clone(CLONE_SYSVSEM)
            // child that was not a thread.
            {
                let vtg = task.security.vtgid.load(Ordering::Acquire);
                let tg = task.tgid.load(Ordering::Acquire);
                ipc::sysv::sem::undo::exit_sem(&task.security.sysvsem_undo,
                    if vtg != 0 { vtg } else { tg });
            }
            // Final `put_cred` for the keyring state (Linux `exit_creds`):
            // drop the thread keyring, the assumed authority, the `jit_keyring`
            // default and this tid's session reference, plus the thread group's
            // process keyring on the last thread. Runs before `mark_done` so
            // the hook's own group-dead test still counts this thread live.
            sched::live::run_keyring_exit(task);
            // Linux `perf_event_exit_task` -> `sync_child_event`: fold every
            // inherited event this task held back into its parent's
            // `child_count` before the fd table (and with it the events
            // themselves) goes away, so a parent's later `read(2)` on its own
            // fd reports the total across every child that ever inherited
            // from it, not just what the parent itself counted.
            // `perf_event_exit_event` — emitted BEFORE the fold-back retires
            // this task's events, so the record still has a ring to land in.
            crate::perf_sideband::note_exit(task.tid, task.tgid.load(Ordering::Relaxed),
                                            task.tid, task.tgid.load(Ordering::Relaxed));
            fs::perf::inherit::on_task_exit(task.tid);
            // Registered io_uring rings hold file references of their own, so
            // they are released alongside the fd table — a ring must not
            // outlive the task that registered it by index.
            crate::io_uring::cancel_task(task);
            // SAFETY: this running task owns its MM slot; I/O access is drained.
            unsafe { task.replace_mm(None); }
            // SysV shm creator teardown (Linux do_exit -> exit_shm, ordered
            // after exit_mm). Per-TASK, not per-group: `shmget` records the
            // creating thread, so a `pthread_exit` orphans exactly the segments
            // that thread created. Running after the mm is gone means this
            // task's own attachments are already off `shm_nattch`, so a segment
            // it created and never shared is reclaimed here rather than leaking
            // until an explicit `IPC_RMID` that never comes.
            ipc::sysv_shm::exit_shm(task);
            task.io_uring_rings_drain();
            // SAFETY: this running task owns its descriptor-table slot, and
            // its user mappings have retired before the open files close.
            unsafe { task.replace_fd_table(None); }
            task.exit_fs();
            // Linux `do_exit`: `if (group_dead) disassociate_ctty(1)`, after
            // the files and fs are gone and BEFORE the parent is notified. A
            // session leader's last thread hangs its terminal up — foreground
            // group SIGHUP'd, line revoked, every session member's terminal
            // cleared. The hook's own group-dead test keeps a `pthread_exit`
            // from touching the session.
            // Linux `do_exit`: `if (group_dead) tty_audit_exit()`. The last
            // thread of an audited thread group writes out the terminal input
            // it had buffered but not yet flushed — the tail of the session,
            // after its last completed line, which nothing else would ever
            // record. Ordered with the other group-dead teardown, and BEFORE
            // the terminal itself is disassociated.
            fs::tty_audit::on_group_exit(task);
            sched::live::run_disassociate_ctty(task);
            sched::live::reparent_children(task.tid);
            task.release_exit_namespaces();
            sched::task_work::close(task);
            sched::live::mark_done(task);
            debug_sched! {
                klog::write_raw(b"[INFO]  sys_exit: tid=");
                klog::write_dec_u64(task.tid as u64);
                klog::write_raw(b" code=");
                klog::write_dec_u64(status as u32 as u64);
                klog::write_raw(b"\n");
            }
            // A non-leader CLONE_THREAD exit (tid != tgid) is NOT a process
            // exit: Linux does not SIGCHLD the parent nor make it a
            // wait4-reapable zombie. pthread_join is served entirely by the
            // clear_child_tid FUTEX_WAKE above; the task is auto-released at
            // the schedule() switch drain (release_task). Only a process /
            // group-leader exit notifies the parent + parks a wait4 zombie.
            // Without this, every glib worker thread (polkitd, NetworkManager,
            // …) piled up as an unreapable zombie AND flooded its own process
            // with spurious SIGCHLD — stalling the polkit-authorized gdm
            // session setup so the greeter never launched.
            if task.tid == task.tgid.load(Ordering::Acquire) {
                sched::live::signal_child_exit(task);
            }
        }
    }
    // SAFETY: process ctx; preempt-off; Zombie state means no re-enqueue.
    unsafe { sched::live::schedule(); }
    // Unreachable — Zombie task isn't re-scheduled.
    loop { core::hint::spin_loop(); }
}

/// Linux `do_exit`'s init guard, run once the exit status is published:
/// `if (unlikely(is_global_init(tsk))) panic("Attempted to kill init!...")`.
///
/// Only the LAST thread of the group trips it — a `pthread_exit` from one of
/// init's threads is ordinary. A pid-namespace init instead takes its
/// namespace with it (`zap_pid_ns_processes`): every remaining member of that
/// namespace is SIGKILLed, and the machine keeps running.
/// # C: O(N_tasks) for a namespace teardown, O(1) otherwise
fn init_exit_check(task: &sched::Task) {
    use core::sync::atomic::Ordering;
    use sched::exit::init::{init_exit, InitExit};
    let group_dead = task.thread_group.is_single_member();
    let is_ns_init = task.security.vtgid.load(Ordering::Acquire) == INIT_VPID;
    let is_global_init = is_ns_init && sched::live::in_initial_pid_namespace(task);
    match init_exit(group_dead, is_global_init, is_ns_init) {
        InitExit::None         => {}
        InitExit::ZapNamespace => {
            sched::live::zap_pid_namespace(task);
            // `zap_pid_ns_processes` closes with `if (pid_ns->reboot)
            // current->signal->group_exit_code = pid_ns->reboot`: an in-namespace
            // reboot(2) reports SIGHUP/SIGINT, not the SIGKILL that tore the
            // namespace down.
            let _ = sched::live::apply_pid_namespace_reboot_status(task);
        }
        InitExit::PanicMachine => {
            // The reference panics with the exit status in the message —
            // `panic("Attempted to kill init! exitcode=0x%08x\n", ...)` — and
            // that number is the whole diagnosis: it names the signal that
            // killed init, or the code it exited with. Written before the
            // panic because a panic message here may only be a literal.
            let mut line = [0u8; 64];
            let head = b"[INIT] Attempted to kill init! exitcode=0x";
            line[..head.len()].copy_from_slice(head);
            let v = task.exit_status.load(Ordering::Acquire) as u64;
            for i in 0..8 {
                let nib = ((v >> ((7 - i) * 4)) & 0xf) as u8;
                line[head.len() + i] = if nib < 10 { b'0' + nib } else { b'a' + (nib - 10) };
            }
            line[head.len() + 8] = b'\n';
            klog::write_raw(&line[..head.len() + 9]);
            panic!("Attempted to kill init!")
        }
    }
}

/// The visible pid of a pid namespace's init, in every namespace.
const INIT_VPID: u32 = 1;
