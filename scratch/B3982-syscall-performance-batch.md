# B3982 syscall performance batch

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3982-syscall-entry-canonical-frame | Remove the second per-task syscall-entry record; `/proc/<pid>/syscall` reads the task-owned architectural frame after inactive-task validation. | Scheduler frame extraction, procfs rendering, and syscall return-path focused tests pass. |
| DONE | B3982-syscall-entry-canonical-frame | Route signed `pid_t` lookup through one owner for `ptrace`, `get_robust_list`, and `kcmp`. | Negative values stop before namespace/registry lookup; positive lookup remains covered. |
| DONE | B3982-syscall-entry-canonical-frame | Reserve the eventfd descriptor before constructing its inode, dentry, and file. | Source-order contract and fd-table reservation tests pass. |
| DONE | B3982-syscall-entry-canonical-frame | Compile the complete production graph. | `make build` passes for x86_64 and aarch64 after the signed-PID helper was added to the production `sched::live::registry` facade. |
| TODO | B3982-syscall-entry-canonical-frame | Measure the combined batch once. | One production x86 boot runs all 472 numeric slots; compare all 385 allocated calls with `/home/nd/ai/perf/full-syscall-matrix/full-matrix.csv`, with outcome mismatches separate. |

Pinned baseline: `/home/nd/ai/perf/full-syscall-matrix`, measured 2026-12-06 on B3973-equivalent main. It covers 472/472 numeric slots, 385/385 allocated entries, 459 timed slots, and 13 dedicated-fixture slots. Batch inputs remain the same static benchmark, 64 MiB image, Q35/KVM Haswell-v4, four vCPUs, 4 GiB, and host CPUs 40-43.
