# B3937 pwrite residual coordination

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3937-pwrite-residual-copy | Re-trace the current buffered `pwrite` path after the direct user-to-page-cache copy landed. | The payload now has one copy. Residual unconditional work includes a cloned retained mount in `mnt_readonly`, global typed-hook registry locking on every successful write, swap-mutation atomics, and repeated page-cache ownership/locking. B3935 measured 847.124 ns versus Linux 181.343 ns (4.67x). |
| TODO | B3937-pwrite-residual-copy | Remove provably redundant ownership and registry locking without weakening mount-readonly, inotify, swap, or page lifetime rules. | Positive controls fail when the old ownership/locking paths are forced and pass restored; focused VFS/fs/ext4 tests and both target checks pass. |
| TODO | B3937-pwrite-residual-copy | Run the unchanged bounded syscall survey. | Five 20,000-call rounds record `pwrite_4k` against B3935 and Linux, with all unrelated medians checked for regressions. |

Issue: KI-1680.
