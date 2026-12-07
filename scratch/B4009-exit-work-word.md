# B4009 canonical exit-work word

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B4009-exit-work-word | Read current return path and pinned Linux 7.2-rc4 `thread_info`/exit-work flow; claim KI-1952. | Current zero-work call graph and Linux single-word gate are named. |
| IN-PROGRESS | B4009-exit-work-word | Inventory every producer and consumer of reschedule, signal, task-work, rseq, freezer, job-control, and NT return work. | Each work bit has one owner, set/clear lifetime, and all production call sites enumerated. |
| TODO | B4009-exit-work-word | Move all return-work admission to one per-task word and delete superseded live flags. | Fast path is one word read and zero branch; no shadow cache or producer bypass remains. |
| TODO | B4009-exit-work-word | Prove producer lifetimes, loop behavior, and generated shape. | Hosted positive controls red/green; x86-64/AArch64 target checks green; assembly shows zero-work skip. |
| TODO | B4009-exit-work-word | Measure all 472 syscall slots against B4008 and pinned Linux. | One final five-round boot; outcomes stable and full distribution recorded. |
