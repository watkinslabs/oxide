# wait_diff — interruptible-wait / restart-semantics differential

Host-oracle differential for the `ERESTARTSYS`-vs-`EINTR` work
(`scratch/interruptible-wait-plan.md`). One glibc-ABI binary runs on this
machine's Linux kernel and inside one oxide boot; the `wdiff|` record
streams must match byte-for-byte.

    make -C userspace/wait_diff run     # oracle only
    make wait-diff-selftest             # falsification gate, ~9min, no boot
    make smoke-wait-diff-x86            # oracle + one boot + diff
    make smoke-wait-diff-arm

## 1 Record contract

`wdiff|<area>|<test>|k=v|...`, fixed order, one line per case. Never print a
raw duration, pid, pointer or a value the two kernels may legitimately
disagree about for reasons unrelated to the semantics under test — print
BUCKETS (`rem_lt_req=1`) and named classes (`outcome=eintr`).

## 2 Read this before changing a sleep case

`nanosleep`/`clock_nanosleep` are **never restarted by `SA_RESTART`**.
`signal(7)` lists the sleep family among the interfaces that always fail
with `EINTR` when a handler runs: they return `-ERESTART_RESTARTBLOCK`,
which `handle_signal` rewrites to `-EINTR` for any handler delivery,
`SA_RESTART` or not. The restart_block continuation is reachable only when
NO handler runs — `sleep|stopcont_restart_block` (SIGSTOP/SIGCONT) is the
case that exercises it.

This is recorded here because the lane was commissioned on the opposite
assumption ("install SA_RESTART, assert `nanosleep` RESUMES"). The oracle
disagreed with the remembered claim before it disagreed with the kernel —
which is the whole argument for running the real syscall on a real Linux
instead of writing down what it ought to do. `sleep|rel_sarestart` and
`sleep|rel_norestart` are deliberately identical; that identity IS the
assertion.

Second non-obvious one: `stopcont_restart_block` returns `rc=0` **with
`rem_written=1`**. Linux copies the remainder out on the first
(pre-stop) pass before arming the block, then completes at the original
absolute deadline. A kernel that only writes `rem` on a final `EINTR`
shows `rem_written=0`.

## 3 Raw syscall vs glibc wrapper

| Case | Uses | Why |
|---|---|---|
| every `sleep\|*` | `syscall(SYS_clock_nanosleep)` | glibc's wrapper RETURNS the errno instead of setting it, and its `nanosleep` is a `clock_nanosleep(CLOCK_REALTIME,0,…)` shim on both arches — raw keeps both arches and both kernels on one ABI |
| `syslog\|*` | `syscall(SYS_syslog)` | no glibc wrapper for the kernel ring |
| everything else | ordinary glibc entry point | the wrapper IS the interface under test, and each is a thin passthrough here |

## 4 Every case must be falsifiable

`WAIT_DIFF_MUTANT=<name>` breaks exactly one case;
`tools/wait-diff-selftest.sh` asserts each mutant changes the records it
should and **no others**. A differential probe that cannot fail makes a
green boot look like evidence.

| Mutant | Breaks |
|---|---|
| `spinnokick` | no peer SIGUSR1 reaches the userspace spinner |
| `spinnoalarm` | the userspace spinner arms no `alarm(2)` |
| `spinnokill` | the spinning thread group is never SIGKILLed |
| `eintr` | strips `SA_RESTART` — every must-resume case |
| `restartall` | forces `SA_RESTART` on — every must-`EINTR` case |
| `absrem` | runs the ABSTIME case relatively (`rem` writeback) |
| `handler` | replaces stop/cont with a handled signal |
| `nofg` | continues the tty job without foregrounding it |
| `wallcpu` | CPU clock -> `CLOCK_MONOTONIC` (the pre-F751 bug) |
| `noburn` | no sibling to advance the process CPU clock |
| `mqnokill` | never signals the parked mq receiver |
| `mqnoprio` | sends every message at the same priority |
| `mqnonotify` | never registers the `mq_notify` signal |
| `mqnothread` | never registers the `mq_notify` thread callback |
| `mqnostate` | leaves the queue empty, so `QSIZE` cannot change |
| `latnowait` | asks for no wait at all (the return-immediately kernel) |
| `latslow` | spends a ~100 ms floor per wait (the B1460 defect) |
| `nopeerwrite` | the readiness poker never writes — every `ready|*_poll_in` + `ready|epoll_pty_in` |
| `nodrain` | the backpressure reader never drains — every `out_after_drain` |
| `nofill` | the backpressure writer never fills — every `out_when_full` |
| `nosig` | drops the mid-wait interrupt entirely (blanket) |
| `sysvavail` | the SysV IPC_NOWAIT cases start satisfiable |
| `sysvnopost` | no SysV peer ever posts/sends/drains |
| `sysvnormid` | never `IPC_RMID`s the set/queue a waiter is parked on |
| `sysvnoundo` | drops `SEM_UNDO` from the undo case |
| `sysvmsgflags` | drops `MSG_NOERROR`/`MSG_EXCEPT`, positive `msgtyp` |
| `sysvdt1page` | `shmdt` -> one-page `munmap` (the historical shmdt bug) |
| `sysvdtbase` | the shmdt-rejection cases get the real attach base |
| `sysvnofork` | no forked second attach for the `shm_nattch` case |
| `shmsplit` | the reader's view of the shared object is replaced by private memory |
| `shmnowrite` | the writer never writes the shared object |
| `shmstale` | the resize reader keeps reading the removed segment |

`latency|*` is the only area whose records depend on how FAST the guest is
rather than on what it decided, so its two buckets are conformance claims, not
scaffolding: `ge_req` excludes a kernel that never waited, `within_budget`
excludes a kernel that quantises every timeout to a periodic scan. Widening
`LAT_BUDGET_MS` past `LAT_ITERS * LAT_FLOOR_SIM_MS` deletes the finding — if it
flakes, measure the guest, do not move the edge.

## 5 A record that goes green for the wrong reason

Two fix lanes found the probe recording a PASS while the kernel was broken.
Both are closed; both are the reason to distrust a bare `outcome=ok`.

- **B1449** — the peer's write beat the interrupting itimer on a loaded
  guest, so `recv` returned its payload, the signal was delivered at the
  syscall tail (`sig=1` STILL held) and the row read as a match for a
  kernel that could not restart at all. Fixed by widening the margin to
  10x (`SIG_DELAY_MS` 150ms vs `RELEASE_MS` 1500ms). `sig=1` proves the
  signal was DELIVERED, never that it arrived inside the wait.
- **B1450** — oxide's CPU-clock sleep returned 0 instantly (unresolved
  clock id sampled as `None`, so it never armed or parked), and
  `sibling_burn_completes` read as a match because a no-op and a correct
  sleep both report `ok`. Fixed by adding `slept=`, which a real sleep
  cannot set without spending the cpu time it waited for.

- **B1461** — `tcp_pollout_backpressure` stopped filling at the FIRST
  `EAGAIN`, which on TCP means "the send queue is momentarily full", not
  "the path is full": loopback drains it into the peer within
  milliseconds, so writability returned with no reader involved and the
  `nodrain` mutant could not change the record at all. Fixed by settling —
  fullness counts only once `EAGAIN` persists across four offers 50 ms
  apart, by which point the peer's receive buffer is full too and only a
  reader can free it. AF_UNIX never showed this (its `EAGAIN` is stable
  because `sk_wmem_alloc` is released by the reader), so the one-kernel
  oracle caught a defect the AF_UNIX twin case hid.

The generalisation: for any case whose success value is also what a
DEGENERATE implementation returns, the record needs a second observable
that the degenerate path cannot fake.

The converse, from F765: that second observable must not be a duration
the two kernels may legitimately disagree about. The SysV `signal_*`
rows shipped a `slept=` bucket and an ARM guest recorded `slept=1` where
the oracle had `slept=0` — the semantics (`eintr`, `sig=1`) were
identical and the bucket was measuring the wall time between arming a
150 ms itimer and the EINTR reaching userspace, i.e. guest wake latency.
`slept=` now appears ONLY on rows where a real wait IS the assertion
(a peer releases at 600 ms, a timeout expires at 400 ms); interrupted
rows do not carry it.

## 6 Every blocking case is bounded

Cases whose failure mode is "never returns" run in a child behind
`wait_bounded`, so a stall records `outcome=blocked` instead of eating the
run. This is not defensive padding: oxide's `fcntl(F_SETLKW)` blocked past
the holder's release on the first guest run and, as an in-process call,
cost all 21 records behind it.

`spinsig|*` (B1471) is the case where the usual guard is itself under test.
Linux delivers on EVERY return to user mode — `__exit_to_user_mode_loop` runs
`arch_do_signal_or_restart()` off the IRQ and exception returns too, not only
the syscall tail — so a task burning CPU with no syscall in its loop still
takes SIGUSR1, its own `alarm(2)` SIGALRM and SIGKILL. Oxide delivered only at
the syscall tail, which makes `alarm()` *and* the follow-up SIGKILL in
`wait_bounded` no-ops for exactly the task they are meant to rescue. The
watchdog is therefore a `MAP_SHARED` stop flag the observer writes and the spin
loop reads — a plain memory load, syscall-free, so the loop always terminates
and the broken kernel yields a different record instead of a hang.

`forced=` is the discriminator on all three rows, and `handled=`/`outcome=`
alone is the §5 trap again: a rescued spinner makes syscalls once it leaves the
loop, and the defective kernel delivers the long-pending signal at that
syscall's tail — so a child SIGKILLed at the very end is indistinguishable by
exit status from one killed promptly. `forced=1` says userspace had to do the
kernel's job. Keep `probe_spinsig` ahead of `probe_sigfpu` in `main.c`:
sigfpu's only guard is the `alarm()` this area proves cannot fire.

## 7 Not covered

| Gap | Why |
|---|---|
| blocking `connect` | no deterministic arrangement — an unreachable peer never completes, so the `SA_RESTART` arm would hang rather than resume |
| `syslog(2)` by default | needs `CAP_SYSLOG` and an EMPTY ring, reachable on the oracle only by CONSUMING the host's kernel ring (global cursor). Opt in with `WAIT_DIFF_SYSLOG=1` |
| PI futexes | `-ENOSYS` in this tree (plan §7, own project) |
| `mq_timedsend` full-queue block | only the receive side is exercised |
| SysV `MSG_COPY` | needs `CONFIG_CHECKPOINT_RESTORE`, absent on stock Fedora |
