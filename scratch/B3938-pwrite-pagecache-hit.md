# B3938 pwrite page-cache resident hit

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3938-pwrite-pagecache-hit | Build the warm 4 KiB `pwrite` operation-count model from exact `origin/main`. | Required payload work is one 4 KiB copy. Residual warm hit performs one delayed-range tree lookup, two page-cache tree lookups, one dirty tree update, page ref/lock atomics, and swap-mutation atomics. |
| TODO | B3938-pwrite-pagecache-hit | Replace the second page-cache tree lookup with canonical per-frame mapping revalidation. | Revalidation remains race-safe against truncate/reclaim and matches the page mapping/index owner shape; a positive control fails, focused PMM/ext4 tests pass, and both target checks pass. |
| TODO | B3938-pwrite-pagecache-hit | Run the unchanged bounded syscall survey. | Five 20,000-call rounds compare `pwrite_4k` with B3937 and Linux; unrelated medians are checked for regressions. |

Issue: KI-1681.
