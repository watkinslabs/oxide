# B4008 syscall-user-dispatch exit fast path

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B4008-sud-exit-fastpath | Read current generated x86 entry/exit and pinned Linux 7.2-rc4 user-dispatch flow; claim KI-1950. | Assembly names the unconditional memory `xchg`; reference gates `on_dispatch` under the user-dispatch syscall-work bit and retains the normal exit path. |
| IN-PROGRESS | B4008-sud-exit-fastpath | Make the syscall-work bit the one live user-dispatch activation owner. | prctl, ptrace set, exec, and fresh-fork lifetimes publish one bit; no parallel live `on` flag remains. |
| TODO | B4008-sud-exit-fastpath | Route rejected calls through the ordinary exit-to-user loop and gate exit-only work exactly once. | Rejected calls skip body, tracepoint, ptrace, and seccomp but deliver SIGSYS before return; ordinary calls execute no `on_dispatch` RMW. |
| TODO | B4008-sud-exit-fastpath | Prove behavior and generated shape. | Hosted decision tests and positive controls red/green; x86_64/AArch64 target checks green; generated ordinary path has no memory `xchg`. |
| TODO | B4008-sud-exit-fastpath | Measure all 472 syscall slots against B4006 and Linux. | One isolated five-round boot; outcomes/classes stable, common-floor and whole-matrix distributions recorded. |
