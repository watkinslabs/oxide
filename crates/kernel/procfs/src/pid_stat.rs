// F351: /proc/<pid>/stat body builder. Extracted from kernel procfs/mod.rs
// to keep that file under the 1000-line cap, mirroring `pid_status`.
// Field 1 (pid) and field 4 (ppid) are namespace-visible PIDs, never the
// internal kernel tid — `ps`/`top` read field 1 and must show 1 for init.

use alloc::vec::Vec;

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
    let mm_field = |f: u32| -> Option<u64> {
        let m = mm.as_ref()?;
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
    for f in 5u32..=52 {
        if f == 5 { push(&mut out, b" "); push_u64(&mut out, pgrp); }
        else if f == 6 { push(&mut out, b" "); push_u64(&mut out, session); }
        else if f == 7 { push(&mut out, b" "); push_u64(&mut out, tty_nr); }
        else if f == 8 { push(&mut out, b" "); push_i64(&mut out, tpgid); }
        else if f == 9 { push(&mut out, b" "); push_u64(&mut out, crate::task_flags::flags(&task)); }
        else if f == 14 { push(&mut out, b" "); push_u64(&mut out, utime); }
        else if f == 15 { push(&mut out, b" "); push_u64(&mut out, stime); }
        else if f == 16 { push(&mut out, b" "); push_u64(&mut out, sched::clock::ns_to_clk_tck(cutime_ns)); }
        else if f == 17 { push(&mut out, b" "); push_u64(&mut out, sched::clock::ns_to_clk_tck(cstime_ns)); }
        else if f == 18 { push(&mut out, b" "); push_i64(&mut out, priority); }
        else if f == 19 { push(&mut out, b" "); push_i64(&mut out, nice); }
        else if f == 22 { push(&mut out, b" "); push_u64(&mut out, starttime); }
        else if f == 25 { push(&mut out, b" "); push_u64(&mut out, rsslim); }
        else if f == 40 { push(&mut out, b" "); push_u64(&mut out, rt_priority); }
        else if f == 41 { push(&mut out, b" "); push_u64(&mut out, policy); }
        else if let Some(v) = mm_field(f) { push(&mut out, b" "); push_u64(&mut out, v); }
        else { push(&mut out, b" 0"); }
    }
    out.push(b'\n');
    out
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
