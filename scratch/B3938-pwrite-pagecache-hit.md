# B3938 pwrite page-cache resident hit

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3938-pwrite-pagecache-hit | Build the warm 4 KiB `pwrite` operation-count model from exact `origin/main`. | Required payload work is one 4 KiB copy. Residual warm hit performs one delayed-range tree lookup, two page-cache tree lookups, one dirty tree update, page ref/lock atomics, and swap-mutation atomics. |
| DONE | B3938-pwrite-pagecache-hit | Replace the second page-cache tree lookup with canonical per-frame mapping revalidation. | Per-frame file mapping/index revalidation is O(1) and clones no owner. The anonymous-owner positive control failed, restored code passed 320 PMM tests, 18 bounded ext4 reclaim/coherency tests, and both target checks. |
| TODO | B3938-pwrite-pagecache-hit | Run the unchanged bounded syscall survey. | Five 20,000-call rounds compare `pwrite_4k` with the same 847.124 ns main baseline and Linux; B3937 remains an independent unmerged delta, and unrelated medians are checked for regressions. |

Issue: KI-1681.
