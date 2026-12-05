# B3937 pwrite residual coordination

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3937-pwrite-residual-copy | Re-trace the current buffered `pwrite` path after the direct user-to-page-cache copy landed. | The payload now has one copy. Residual unconditional work includes a cloned retained mount in `mnt_readonly`, global typed-hook registry locking on every successful write, swap-mutation atomics, and repeated page-cache ownership/locking. B3935 measured 847.124 ns versus Linux 181.343 ns (4.67x). |
| DONE | B3937-pwrite-residual-copy | Remove provably redundant ownership and registry locking without weakening mount-readonly, inotify, swap, or page lifetime rules. | `mnt_readonly` borrows its retained mount; inactive fsnotify and generic observer paths avoid the global hook lock. The planted broken first-mark transition failed its named test, restored code passed 216 inotify tests; the VFS mount-readonly tests and both kernel target checks pass. |
| DONE | B3937-pwrite-residual-copy | Run the unchanged bounded syscall survey. | `/home/nd/ai/perf/B3937-pwrite-coordination` has 80 records. Median `pwrite_4k` is 817.322 ns versus B3935 847.124 ns (-3.52%; normalized to `gettid`, -4.42%) and Linux 181.343 ns: 4.67x -> 4.51x. No unrelated median regressed beyond 2%. |

Issue: KI-1680.
