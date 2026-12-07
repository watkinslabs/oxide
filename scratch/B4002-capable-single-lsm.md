# B4002 syscall capable single LSM evaluation

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B4002-syscall-capable-single-lsm | Claim KI-1936 from current `main`. | One owner; existing pipe, Venus, and NT lanes untouched. |
| IN-PROGRESS | B4002-syscall-capable-single-lsm | Route `capable()` through one capability-policy evaluation. | Linux-shaped single owner; no cached verdict or bypass. |
| TODO | B4002-syscall-capable-single-lsm | Prove the common helper and call-site batch. | Positive control red; hosted policy tests green; production x86_64 and AArch64 checks green. |
| TODO | B4002-syscall-capable-single-lsm | Measure affected syscalls. | Same full-matrix workload, one final boot; finit_module, swapon, sethostname, setdomainname, and unaffected controls recorded. |
