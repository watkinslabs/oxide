# B3953 page-cache canonical radix index

Issue: KI-1726.

Goal: replace ext4's per-inode ordered resident-page map with the kernel's
existing page-index radix tree while preserving the lookup/pin/page-lock/
identity-recheck protocol and nonblocking reclaim.

- [x] Audit every resident-page removal path and reject blocking page-lock
  acquisition in reclaim.
- [x] Match Linux's canonical `mapping->i_pages` shape: one radix index, a
  transient page pin, page lock, then an identity recheck.
- [x] Convert range walks, final release, reclaim, truncate and `cachestat` to
  the same canonical index; no second cache or ownership index was added.
- [x] Block radix tests pass 8/8 and the complete hosted ext4 suite passes.
- [x] Positive control: disabling `for_each_range` makes
  `a_range_walk_returns_only_the_window` fail (`[]` versus
  `[64, 65, 66, 67]`); restored implementation passes.
- [x] Normal x86_64 and AArch64 kernel target checks pass. The all-debug gate
  remains blocked by pre-existing KI-1679 in `nt_process_build`, outside this
  branch.
- [x] Run the unchanged five-round syscall survey twice and reject the
  candidate: both boots were globally faster, but normalized cached-I/O cost
  regressed. No kernel code is retained.

Linux reference: 7.2.0-rc4 `filemap_get_entry`/`__filemap_get_folio_mpol` and
`generic_perform_write`. The index lookup is radix/XArray-shaped, the folio is
pinned before the mapping lock is dropped, and identity is rechecked after the
folio lock. Oxide retains that ordering; reclaim continues to use page
`try_lock` and never sleeps waiting for an I/O owner.

Results: the two candidate boots completed 80/80 records. Against B3952, raw
`pread_4k` changed 301.479 ns to 284.625/289.837 ns and raw `pwrite_4k`
changed 815.924 ns to 762.753/783.788 ns, but `gettid` simultaneously changed
63.222 ns to 58.376/58.658 ns. Normalized `pread/gettid` therefore regressed
from 4.769 to 4.876/4.941, and `pwrite/gettid` regressed from 12.906 to
13.066/13.362. The radix conversion is structurally correct but not the source
of the remaining fixed per-operation cost. Artifacts:
`/home/nd/ai/perf/B3953-pagecache-radix`.

Next dependency: the common PMM page-lock acquisition performs an initial
metadata existence lookup and then calls `try_lock_page`, which looks up the
same metadata again on every uncontended `pread`/`pwrite`. Audit that fast path
separately; do not fold it into this rejected index experiment.
