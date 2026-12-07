# B4003 getppid direct parent identity

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B4003-getppid-direct-parent | Claim KI-1939 from current `main`. | One owner; the existing pipe, Venus, and NT lanes remain untouched. |
| DONE | B4003-getppid-direct-parent | Replace global registry resolution with the existing parent/thread-group ownership graph. | Linux-shaped direct parent read; clone, UMH, native-NT, and reparent paths publish the same canonical link; namespace-visible TGID preserved; no cache or fallback. |
| DONE | B4003-getppid-direct-parent | Prove parent, thread-parent, reparent, and namespace behavior. | Registry-lookup positive control red; four focused hosted tests and both production architectures green. |
| DONE | B4003-getppid-direct-parent | Measure the complete syscall matrix. | One isolated 472-slot boot kept every outcome/class stable and had no >10% regression. `getppid` fell 25.0% (119.153 -> 89.316 ns), from 2.6777x to 2.0072x Linux; artifact: `/home/nd/ai/perf/B4003-getppid-direct-parent`. |

The remaining `getppid` gap is not a registry search: its 89.316 ns now sits
about 30 ns above the same-build `getpid`/`gettid` syscall floor (58.756 /
56.379 ns), reflecting the synchronized parent-link read. Closing that gap
requires a shared task-identity/RCU-shaped owner, not another lookup shortcut.
