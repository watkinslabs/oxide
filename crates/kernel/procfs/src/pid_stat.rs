// F351: /proc/<pid>/stat body builder. Extracted from kernel procfs/mod.rs
// to keep that file under the 1000-line cap, mirroring `pid_status`.
// Field 1 (pid) and field 4 (ppid) are namespace-visible PIDs, never the
// internal kernel tid — `ps`/`top` read field 1 and must show 1 for init.
// Fields printed 0 by value: 21 itrealvalue, 29/30 esp/eip (zero outside a
// core dump), 36/37, 42 delayacct (no delay accounting), 43/44 guest time (no
// guest vCPUs). Open: 8 tpgid, 52 exit_code (ledger).

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

/// Fields 31-34 print only the first 31 signals (the obsolete decimal
/// sigsets; `/proc/<pid>/status` carries the full masks).
const LEGACY_SIGSET: u64 = 0x7fff_ffff;
/// Field 38 for a thread that is not its group's leader.
const NO_EXIT_SIGNAL: i64 = -1;

/// # C: O(1) — fixed field set; two registry lookups for the vpids.
pub fn body(tid: u32, whole: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(192);
    let task = match sched::live::registry::lookup(tid) { Some(t) => t, None => return out };
    let vpid = sched::live::registry::display_vtid(tid);
    let ppid = sched::live::registry::parent_vpid(tid);
    let reader = sched::live::registry::reader_pid_ns();
    let pgrp = task.pgrp().nr_in_or_tid(&reader) as u64;
    let session = task.session().nr_in_or_tid(&reader) as u64;
    push_u64(&mut out, vpid);
    // `comm` (field 2): the exec'd program's basename (Linux), not the generic
    // fork-time name — `ps`/`top`/`pidof` key off this.
    let comm = task.comm();
    push(&mut out, b" ("); push(&mut out, comm.as_bytes()); push(&mut out, b") ");
    out.push(task.linux_state_char()); out.push(b' ');
    push_u64(&mut out, ppid);
    // Fields 14/15 are Linux's split user/system CPU clocks, converted to
    // USER_HZ. `sum_exec_runtime` is scheduler runtime, not a substitute for
    // utime; reporting it in field 14 and hardcoding field 15 made every
    // syscall-heavy process appear to spend zero time in the kernel.
    let (utime_ns, stime_ns) = if whole { task.thread_group.adjusted_cputime() } else { task.adjusted_cputime() };
    let (cutime_ns, cstime_ns) = task.thread_group.child_acct().cpu_ns();
    let utime = sched::clock::ns_to_clk_tck(utime_ns);
    let stime = sched::clock::ns_to_clk_tck(stime_ns);
    let starttime = crate::proc_clock::ReaderClock::current()
        .starttime_ticks(task.start_boottime_ns);
    // mm-layout numeric fields (Linux `/proc/pid/stat`): 26 startcode,
    // 27 endcode, 28 startstack, 45 start_data, 46 end_data, 47 start_brk,
    // 48 arg_start, 49 arg_end, 50 env_start, 51 env_end. Sourced from the
    // AddressSpace bounds set at execve / rewritten by prctl(PR_SET_MM).
    // task is a foreign task (arbitrary tid): clone_mm pins against a
    // concurrent exit/execve mm replacement on another CPU.
    let mm = task.clone_mm();
    // An unpermitted reader sees 1 for start/end code and 0 for the rest
    // (Linux hides the layout from it but still marks a user mm).
    let mm_field = |f: u32, permitted: bool| -> Option<u64> {
        let m = mm.as_ref()?;
        if !permitted { return matches!(f, 26 | 27).then_some(1); }
        Some(match f {
            26 => m.start_code(),  27 => m.end_code(),   28 => m.start_stack(),
            45 => m.start_data(),  46 => m.end_data(),   47 => m.start_brk(),
            48 => m.arg_start(),   49 => m.arg_end(),    50 => m.env_start(),
            51 => m.env_end(),
            _  => return None,
        })
    };
    // Fields 40 (rt_priority) and 41 (policy) are the scheduler-policy pair
    // `ps -o rtprio,cls` reads; they must come from `task_struct::policy`, not
    // a hardcoded 0 (`chrt`-set RT tasks otherwise render as SCHED_OTHER).
    let sched = task.priority_snapshot();
    let priority = sched.prio.linux_prio().unwrap_or(sched::task::MAX_PRIO) as i64;
    let nice = sched.static_prio.nice().unwrap_or(0) as i64;
    let rt_priority = sched.rt_priority as u64;
    let policy = sched.policy.code() as u64;
    // Field 25 (rsslim): `sig->rlim[RLIMIT_RSS].rlim_cur`. This is the ONLY
    // place upstream reads RLIMIT_RSS — nothing enforces it — so a hardcoded 0
    // was the limit reading as "no resident pages allowed" to every tool that
    // parses it.
    let rsslim = task.rlimit(sched::rlimit::rlim::RSS).0;
    let (tty_nr, tpgid) = tty_fields(task.ctty().map(|t| t.rdev()));
    // Linux `ptrace_may_access(PTRACE_MODE_READ_FSCREDS)` gates the mm layout,
    // the wchan flag and the exit code. No current task = in-kernel reader.
    let permitted = sched::live::current().is_none_or(|cur|
        sched::ptrace_access::may_access_mode(cur, &task, sched::ptrace_access::Mode::FsCreds).is_ok());
    let tgid = task.tgid.load(Ordering::Acquire);
    let num_threads = sched::live::registry::thread_entries(tgid).len() as u64;
    // Fields 10-13: whole-process faults are the group's own counters (every
    // thread, live or exited); a thread's are its own. Children's are the
    // reaped totals either way.
    let (min_flt, maj_flt) = if whole {
        let g = task.thread_group.group_acct().snapshot(); (g.minflt, g.majflt)
    } else { (task.min_flt.load(Ordering::Relaxed), task.maj_flt.load(Ordering::Relaxed)) };
    let children = task.thread_group.child_acct().snapshot();
    // Fields 23/24: `task_vsize` (bytes) and `get_mm_rss` (pages).
    let mem = crate::pid_mem::mem_status(&task);
    let (vsize, rss) = mem.map_or((0, 0), |m| (m.total_vm_bytes, m.rss_pages()));
    let (sig_ign, sig_cgt) = sigign_sigcatch(&task);
    let running = matches!(task.state(), sched::TaskState::Runnable | sched::TaskState::Waking);
    let wchan = permitted && (!whole || num_threads < 2) && !running;
    // A CLONE_THREAD member has no exit signal (`-1`); a process reports its own.
    let exit_signal = if task.tid == tgid { task.exit_signal.load(Ordering::Acquire) as i64 } else { NO_EXIT_SIGNAL };
    let processor = match task.cpu.load(Ordering::Acquire) { u16::MAX => 0, c => c as u64 };
    for f in 5u32..=52 {
        push(&mut out, b" ");
        match f {
            5 => push_u64(&mut out, pgrp),
            6 => push_u64(&mut out, session),
            7 => push_u64(&mut out, tty_nr),
            8 => push_i64(&mut out, tpgid),
            9 => push_u64(&mut out, crate::task_flags::flags(&task)),
            10 => push_u64(&mut out, min_flt),
            11 => push_u64(&mut out, children.minflt),
            12 => push_u64(&mut out, maj_flt),
            13 => push_u64(&mut out, children.majflt),
            14 => push_u64(&mut out, utime),
            15 => push_u64(&mut out, stime),
            16 => push_u64(&mut out, sched::clock::ns_to_clk_tck(cutime_ns)),
            17 => push_u64(&mut out, sched::clock::ns_to_clk_tck(cstime_ns)),
            18 => push_i64(&mut out, priority),
            19 => push_i64(&mut out, nice),
            20 => push_u64(&mut out, num_threads),
            22 => push_u64(&mut out, starttime),
            23 => push_u64(&mut out, vsize),
            24 => push_u64(&mut out, rss),
            25 => push_u64(&mut out, rsslim),
            31 => push_u64(&mut out, task.sigpending.load(Ordering::Acquire) & LEGACY_SIGSET),
            32 => push_u64(&mut out, task.sigmask.load(Ordering::Acquire) & LEGACY_SIGSET),
            33 => push_u64(&mut out, sig_ign & LEGACY_SIGSET),
            34 => push_u64(&mut out, sig_cgt & LEGACY_SIGSET),
            35 => push_u64(&mut out, wchan as u64),
            38 => push_i64(&mut out, exit_signal),
            39 => push_u64(&mut out, processor),
            40 => push_u64(&mut out, rt_priority),
            41 => push_u64(&mut out, policy),
            _ => push_u64(&mut out, mm_field(f, permitted).unwrap_or(0)),
        }
    }
    out.push(b'\n');
    out
}

/// Signals 1..=64 whose action is `SIG_IGN`, and those with a real handler
/// (`collect_sigign_sigcatch`); shared with `/proc/<pid>/status`. # C: O(64)
pub(crate) fn sigign_sigcatch(task: &sched::Task) -> (u64, u64) {
    const NSIG: u32 = 64;
    let (mut ign, mut cgt) = (0u64, 0u64);
    let actions = task.sigactions_ref();
    for sig in 1..=NSIG {
        let act = actions.get(sig);
        let bit = 1u64 << (sig - 1);
        if act.is_ignored() { ign |= bit; }
        else if act.is_caught() { cgt |= bit; }
    }
    (ign, cgt)
}

/// Fields 7 (`tty_nr`) and 8 (`tpgid`) from the controlling terminal's
/// device number (`Inode::rdev`, already in the user `new_encode_dev` form).
/// No controlling terminal: `0` and `-1`. A nonzero `tty_nr` is what a
/// shutdown broadcast keys SIGHUP on (shells ignore SIGTERM). The terminal's
/// foreground group is not yet projected: `0` while a terminal is attached.
/// # C: O(1)
pub fn tty_fields(ctty_rdev: Option<u32>) -> (u64, i64) {
    match ctty_rdev { Some(rdev) => (rdev as u64, 0), None => (0, -1) }
}

fn push(v: &mut Vec<u8>, b: &[u8]) { v.extend_from_slice(b); }

fn push_u64(v: &mut Vec<u8>, mut n: u64) {
    if n == 0 { v.push(b'0'); return; }
    let mut buf = [0u8; 20]; let mut i = 0;
    while n > 0 { buf[i] = b'0' + (n % 10) as u8; n /= 10; i += 1; }
    while i > 0 { i -= 1; v.push(buf[i]); }
}

fn push_i64(v: &mut Vec<u8>, n: i64) {
    if n < 0 { v.push(b'-'); }
    push_u64(v, n.unsigned_abs());
}
