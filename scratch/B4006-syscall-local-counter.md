# B4006 syscall-local diagnostic counter

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B4006-syscall-local-counter | Claim KI-1944 from current `main`. | One owner; existing pipe, NT, and game lanes untouched. |
| IN-PROGRESS | B4006-syscall-local-counter | Remove the locked RMW from the every-syscall diagnostic counter. | Single-writer task invariant explicit; atomic foreign snapshots retained; no diagnostic feature removed. |
| TODO | B4006-syscall-local-counter | Prove counter semantics and both architectures. | Positive control red; focused hosted test and x86_64/AArch64 production checks green. |
| TODO | B4006-syscall-local-counter | Measure the complete syscall matrix. | One final isolated 472-slot boot; all outcomes/classes stable and whole-matrix distribution compared with B4003/Linux. |
