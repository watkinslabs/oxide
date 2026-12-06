# B3968 PID 1 publication readiness

## Observation

- The syscall-survey PID 1 exited with status 2 before its first output in 1 of 3 B3967 boots.
- The same status exists in unrelated 2026-11-29 AArch64 evidence, so the failure predates the AF_UNIX lane.
- A B3968 devtmpfs-replay candidate still failed in 1 of 10 boots after the serial node had been proven openable before handoff.
- The failed disk had no `/root/stat-cost`; the wrapper therefore failed in its pre-output `getpid`, tty-open, or `uname` prefix.

## Cause

The boot loader used `spawn_user_thread_with_vpid`, which published and woke PID 1, and only then installed its fd table. Local IRQ masking protected the boot CPU but did not prevent a secondary CPU from scheduling the runnable task. The source comment documented the no-fd failure window but incorrectly treated local interrupt masking as a system-wide exclusion mechanism.

Linux completes child construction, including file-table setup, before `wake_up_new_task`. B3968 now uses the existing unpublished-task lifecycle on both architectures: construct, arm user entry, install fd table, publish, wake.

## Related devtmpfs repair

The initial console hypothesis exposed a separate real invariant gap. A devtmpfs remount now replays every registered device without replacing live inodes, and the boot path proves the configured serial device through its canonical open/release operation before PID 1 handoff.

## Verification

- `cargo test -p smoke --test init_publish_order`: 2 passed.
- Positive control: publishing x86 PID 1 before fd installation made the ordering test fail; restoring the correct order passed.
- devfs suite: 30 passed.
- x86_64 and AArch64 production target checks passed; AArch64 retained the existing unused `nt_debug_object::exception` warning.
- `make smoke`: x86_64 and AArch64 each passed userspace/systemd liveness and serial RX on attempt 1.
- `make feature-gate`: blocked by the pre-existing fresh-main `debug-faultdiag` call to missing `enoexec()` in `nt_process_build/exec.rs`; this branch does not touch that file.

Diagnostic artifacts: `/home/nd/ai/perf/B3968-console-readiness`.
