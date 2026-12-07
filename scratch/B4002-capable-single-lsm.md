# B4002 syscall capable single LSM evaluation

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B4002-syscall-capable-single-lsm | Claim KI-1936 from current `main`. | One owner; existing pipe, Venus, and NT lanes untouched. |
| DONE | B4002-syscall-capable-single-lsm | Route `capable()` through one capability-policy evaluation. | Linux-shaped single owner; no cached verdict or bypass. |
| DONE | B4002-syscall-capable-single-lsm | Prove the common helper and call-site batch. | Positive control red; 12 hosted permission tests and production x86_64/AArch64 checks green. |
| IN-PROGRESS | B4002-syscall-capable-single-lsm | Measure affected syscalls. | Same full-matrix workload, one final boot; finit_module, swapon, sethostname, setdomainname, and unaffected controls recorded. |
