# B3982 syscall performance batch

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3982-syscall-entry-canonical-frame | Remove the second per-task syscall-entry record; `/proc/<pid>/syscall` reads the task-owned architectural frame after inactive-task validation. | Scheduler frame extraction, procfs rendering, and syscall return-path focused tests pass. |
| DONE | B3982-syscall-entry-canonical-frame | Route signed `pid_t` lookup through one owner for `ptrace`, `get_robust_list`, and `kcmp`. | Negative values stop before namespace/registry lookup; positive lookup remains covered. |
| DONE | B3982-syscall-entry-canonical-frame | Reserve the eventfd descriptor before constructing its inode, dentry, and file. | Source-order contract and fd-table reservation tests pass. |
| DONE | B3982-syscall-entry-canonical-frame | Compile the complete production graph. | `make build` passes for x86_64 and aarch64 after the signed-PID helper was added to the production `sched::live::registry` facade. |
| DONE | B3982-syscall-entry-canonical-frame | Measure the combined batch once. | One production x86 boot completed all 2,360 rows: five rounds of all 472 numeric slots and all 385 allocated calls. Artifacts: `/home/nd/ai/perf/B3982-syscall-batch`. |

Pinned baseline: `/home/nd/ai/perf/full-syscall-matrix`, measured 2026-12-06 on B3973-equivalent main. It covers 472/472 numeric slots, 385/385 allocated entries, 459 timed slots, and 13 dedicated-fixture slots. Batch inputs remain the same static benchmark, 64 MiB image, Q35/KVM Haswell-v4, four vCPUs, 4 GiB, and host CPUs 40-43.

The candidate preserves the baseline's 360 comparable allocated rows and 12
separately reported outcome mismatches. Its comparable allocated median is
1.4411x Linux (baseline 1.4930x); rows above 2x fall 50 to 43, above 3x fall
19 to 15, above 5x fall 9 to 5, and above 10x fall 4 to zero.

| syscall | Linux ns | baseline ns | candidate ns | baseline ratio | candidate ratio | candidate speedup |
|---|---:|---:|---:|---:|---:|---:|
| `ptrace` | 45.987 | 834.060 | 59.557 | 18.1370x | 1.2951x | 14.004x |
| `get_robust_list` | 45.102 | 829.364 | 69.803 | 18.3886x | 1.5477x | 11.881x |
| `eventfd` saturated | 65.119 | 1347.238 | 122.852 | 20.6888x | 1.8866x | 10.966x |
| `kcmp` | 47.093 | 830.258 | 68.420 | 17.6301x | 1.4529x | 12.135x |

Of all 459 timed slots with identical outcomes, 53 improve by more than 5%
and one regresses by more than 5%. The lone row is `pipe`, whose candidate
median is 2424.021 ns versus 1962.737 ns; its highly variable five-round
ranges overlap (candidate 1744.185-2865.749 ns, baseline
1684.644-2693.674 ns), while the changed entry work is removed equally from
every syscall. It is retained in the artifact and not treated as an
attributable batch regression.
