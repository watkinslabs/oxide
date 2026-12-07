# B4002 syscall capable single LSM evaluation

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B4002-syscall-capable-single-lsm | Claim KI-1936 from current `main`. | One owner; existing pipe, Venus, and NT lanes untouched. |
| DONE | B4002-syscall-capable-single-lsm | Route `capable()` through one capability-policy evaluation. | Linux-shaped single owner; no cached verdict or bypass. |
| DONE | B4002-syscall-capable-single-lsm | Prove the common helper and call-site batch. | Positive control red; 12 hosted permission tests and production x86_64/AArch64 checks green. |
| DONE | B4002-syscall-capable-single-lsm | Measure affected syscalls. | One full 472-slot boot kept every outcome/class stable. `finit_module` fell 24.4% (154.110 -> 116.506 ns) and `init_module` fell 26.4% (157.302 -> 115.773 ns); artifact: `/home/nd/ai/perf/B4002-capable-single-lsm`. |

The full matrix still has 360 comparable allocated rows and 12 pre-existing
Linux/Oxide outcome mismatches. Its median ratio moved from 1.4282x to 1.4159x.
`sched_yield` was bimodal in this boot (three normal rounds and two host-delay
rounds), despite no scheduler source change; it is retained in the raw data and
excluded from claims about this capability-path change.
