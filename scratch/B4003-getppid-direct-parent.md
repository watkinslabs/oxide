# B4003 getppid direct parent identity

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B4003-getppid-direct-parent | Claim KI-1939 from current `main`. | One owner; the existing pipe, Venus, and NT lanes remain untouched. |
| DONE | B4003-getppid-direct-parent | Replace global registry resolution with the existing parent/thread-group ownership graph. | Linux-shaped direct parent read; namespace-visible TGID preserved; no cache or duplicated identity. |
| DONE | B4003-getppid-direct-parent | Prove parent, thread-parent, reparent, and namespace behavior. | Registry-lookup positive control red; four focused hosted tests and both production architectures green. |
| IN-PROGRESS | B4003-getppid-direct-parent | Measure the complete syscall matrix. | One final 472-slot boot; all outcomes/classes stable and `getppid` compared with B4002 and pinned Linux. |
