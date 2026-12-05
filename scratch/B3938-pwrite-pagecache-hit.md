# B3938 pwrite page-cache resident hit

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3938-pwrite-pagecache-hit | Build the warm 4 KiB `pwrite` operation-count model from exact `origin/main`. | Required payload work is one 4 KiB copy. Residual warm hit performs one delayed-range tree lookup, two page-cache tree lookups, one dirty tree update, page ref/lock atomics, and swap-mutation atomics. |
| DONE | B3938-pwrite-pagecache-hit | Replace the second page-cache tree lookup with canonical per-frame mapping revalidation. | Per-frame file mapping/index revalidation is O(1) and clones no owner. The anonymous-owner positive control failed, restored code passed 320 PMM tests, 18 bounded ext4 reclaim/coherency tests, and both target checks. |
| DONE | B3938-pwrite-pagecache-hit | Run the unchanged bounded syscall survey. | `/home/nd/ai/perf/B3938-pwrite-pagecache-hit` has 80 records. Combined-main median `pwrite_4k` is 810.277 ns: B3937 817.322 ns -> 810.277 ns (-0.86%), original main 847.124 ns -> 810.277 ns (-4.35%), and Linux 181.343 ns gives 4.47x. `mprotect_pair` was the only unrelated median beyond 2% (+2.06%). |

Issue: KI-1681.
