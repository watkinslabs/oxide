# B4009 canonical exit-work word

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B4009-exit-work-word | Read current return path and pinned Linux 7.2-rc4 `thread_info`/exit-work flow; claim KI-1952. | Current zero-work call graph and Linux single-word gate are named. |
| DONE | B4009-exit-work-word | Inventory every producer and consumer of reschedule, signal, task-work, rseq, freezer, job-control, and NT return work. | NEED_RESCHED, SIGPENDING, NOTIFY_SIGNAL, FREEZE and NT publish at canonical mutations; RSEQ remains an event; raw production clears reconcile before return. |
| DONE | B4009-exit-work-word | Move all return-work admission to one per-task word and delete superseded live flags. | `TaskCore::thread_flags` replaces the resched bool; generated `oxide_syscall_dispatch` loads it once, masks `0x7f`, and branches over the cold executor. |
| DONE | B4009-exit-work-word | Prove producer lifetimes, loop behavior, and generated shape. | 13 focused sched tests green; source-shape positive control RED with inline gate removed then GREEN restored; x86-64/AArch64 kernel checks green; x86 release disassembly proves the skip. |
| DONE | B4009-exit-work-word | Measure all 472 syscall slots against B4008 and pinned Linux. | One final five-round boot completed all 2,360 rows with no panic or foreign-QEMU overlap: median Linux ratio 1.228x; 458/459 timed slots improved by more than 2%; geomean change -11.82%; no outcome/class changes. |
| DONE | B4009-exit-work-word | Explain and remove the lone `shmget` regression. | All five rounds exposed eager `segment_file_name` allocation on the hostile EINVAL path after optimizer layout changed. Name construction now lives explicitly in the lazy backing callback, with a source contract test; lookup/error behavior no longer depends on optimizer sinking. |
