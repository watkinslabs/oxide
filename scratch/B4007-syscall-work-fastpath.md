# B4007 syscall-work fast path

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B4007-syscall-work-fastpath | Verify current and Linux entry structures; claim KI-1948. | Generated B4006 entry proves unconditional slow call; pinned Linux reference uses one work-word branch. |
| IN-PROGRESS | B4007-syscall-work-fastpath | Make the per-task work word own rseq, user dispatch, ptrace, seccomp, and tracepoint activation. | Every producer sets/clears its bit with its semantic state; fork, exec, detach, TSYNC, and restore paths audited. |
| TODO | B4007-syscall-work-fastpath | Route entry through one inline work-word branch and Linux ordering. | No-work generated entry has one load/test and no slow-helper call; uncommon behavior remains covered. |
| TODO | B4007-syscall-work-fastpath | Prove correctness on hosted and both kernel targets. | Positive control red; focused tests and x86_64/AArch64 production checks green. |
| TODO | B4007-syscall-work-fastpath | Measure the complete syscall matrix. | One isolated five-round 472-slot boot; all baseline outcomes/classes stable and whole-matrix distribution compared with B4006/Linux. |
