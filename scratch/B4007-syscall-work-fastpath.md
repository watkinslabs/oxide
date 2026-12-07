# B4007 syscall-work fast path

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B4007-syscall-work-fastpath | Verify current and Linux entry structures; claim KI-1948. | Generated B4006 entry proves unconditional slow call; pinned Linux reference uses one work-word branch. |
| DONE | B4007-syscall-work-fastpath | Make the per-task work word own rseq, user dispatch, ptrace, seccomp, and tracepoint activation. | Every producer sets/clears its bit with its semantic state; fork, exec, detach, TSYNC, and restore paths audited. |
| DONE | B4007-syscall-work-fastpath | Route entry through one inline work-word branch and Linux ordering. | Generated no-work entry has one load/test and no slow-helper call; uncommon behavior remains covered. |
| DONE | B4007-syscall-work-fastpath | Prove correctness on hosted and both kernel targets. | Positive controls red; focused tests and x86_64/AArch64 production checks green. |
| DONE | B4007-syscall-work-fastpath | Measure the complete syscall matrix and retain only a material gain. | Five 472-slot rounds were outcome-stable but host-contaminated at the tail. Median change -0.3039%, geomean +0.0579%; implementation rejected and reverted as performance-neutral. |
