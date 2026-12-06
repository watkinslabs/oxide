# B3983 syscall validation costs

Commit `3dadef164` removes work shared by the slowest validation paths:

- `msync` now completes scalar flag, alignment, rounding, overflow, and
  zero-length admission before taking a VMA snapshot.
- SysV IPC credentials keep the current task as their source and resolve
  supplementary groups or LSM-aware capabilities only when DAC/privilege
  fallback needs them.
- IPC namespace finalization is registered once at namespace creation;
  syscall entry reads the task-retained namespace ID without cloning its
  owner or revisiting the finalizer list.
- `semget`, `semctl`, `msgrcv`, and `msgctl` run their existing negative scalar
  checks before resolving namespace and credentials.

Verification:

- `cargo test -p ipc --lib`: 1,813 passed.
- scheduler namespace tests: passed.
- warning-as-error release kernel builds: x86_64 and aarch64 passed.
- hosted gate: 185 crates passed.
- test-build gate: 185 crates passed.
- frame-size gate: x86_64 passed. The known KI-1397 NT desktop stack chain and
  KI-1679 debug-all `enoexec` failures were reproduced before their documented
  narrow push bypasses; the global lint-ratchet drift was likewise reproduced.

One Q35/KVM boot measured five rounds of all syscall numbers 0-471: 2,360
rows, 472/472 numeric slots, 385 allocated entries, 459 timed slots, and no
Oxide outcome change from B3982. Full artifacts live at
`/home/nd/ai/perf/B3983-syscall-validation-costs`.

The comparable allocated median moved from 1.4411x to 1.4202x Linux. Counts
above 2x moved 43 to 35, above 3x moved 15 to eight, and above 5x moved five
to zero. Target ratios are: `msync` 1.4876x, `shmget` 1.3552x, `semget`
1.3688x, `semctl` 1.3421x, `msgget` 1.4856x, `msgrcv` 1.2853x, and `msgctl`
1.3396x. No timed row regressed by more than 10 percent.
