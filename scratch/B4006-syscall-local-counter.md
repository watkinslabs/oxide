# B4006 syscall-local diagnostic counter

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B4006-syscall-local-counter | Claim KI-1944 from current `main`. | One owner; existing pipe, NT, and game lanes untouched. |
| DONE | B4006-syscall-local-counter | Remove the locked RMW from the every-syscall diagnostic counter. | Single-writer task invariant explicit; atomic foreign snapshots retained; generated entry uses plain `incq`. |
| DONE | B4006-syscall-local-counter | Prove counter semantics and both architectures. | Positive control red; 12 focused hosted tests and x86_64/AArch64 production checks green. |
| DONE | B4006-syscall-local-counter | Measure the complete syscall matrix. | One isolated five-round 472-slot boot; zero baseline class/outcome changes and zero >10% regressions. |
