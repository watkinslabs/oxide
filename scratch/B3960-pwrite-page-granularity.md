# B3960 — page-granular reserved buffered writes

Issue: KI-1744.

The pinned syscall image uses 1 KiB ext4 blocks on a 4 KiB page machine. The
old buffered-write loop bounded every transaction by the filesystem block, so
one aligned 4 KiB hot `pwrite` repeated the same page lookup, object pin, page
lock, dirty-tree update, size publication, unlock, and object release four
times.

Linux's delayed-allocation path obtains and locks one folio in
`ext4_da_write_begin` for the complete page-bounded write, then prepares the
intersecting filesystem blocks beneath that ownership boundary. B3960 gives
already-reserved delayed writes the same shape. Cold allocation and immediate
write paths remain block-granular, preserving their successful-prefix and
allocation-failure behavior.

For a page-bounded write of length `L`, page size `P`, and filesystem block
size `B`, redundant page-ownership transactions change from
`O(ceil(L / B))` to `O(ceil(L / P))`. Data copying remains `O(L)` and cold
block allocation remains `O(ceil(L / B))`.

## Performance

Five 20,000-call rounds used the unchanged B3956 base image and survey source.
The candidate completed all 80 records with zero syscall errors and emitted
`STAT_COST_DONE`.

| call | B3956 main | B3960 | raw change | Linux | B3960 / Linux |
|---|---:|---:|---:|---:|---:|
| `pwrite_4k` | 733.536 ns | 506.765 ns | -30.91% | 181.343 ns | 2.79x |
| `pread_4k` | 276.338 ns | 274.505 ns | -0.66% | 132.850 ns | 2.07x |
| `gettid` | 57.436 ns | 57.212 ns | -0.39% | 43.544 ns | 1.31x |

Normalized as `pwrite/gettid`, the write improves 30.64%. Subtracting the
`gettid` transition/control cost, the remaining write cost falls from 676.100
to 449.553 ns (-33.51%). No surveyed operation regressed by more than 10%.

Artifacts: `/home/nd/ai/perf/B3960-pwrite-page-granularity`. The base-image
and survey-source SHA-256 values match B3956. Candidate survey kernel SHA-256:
`508f0d5d16eff80f05213651577706fecbf3805edcc3f320b8882ecf164109fd`.

## Verification

- Ext4 hosted suite: 714/714 after one unrelated commit-timer sampling flake
  passed both its focused rerun and the complete rerun.
- Positive control: restoring the unconditional small-block split made the
  reserved-page test fail `1024 != 4096`; restored code passed.
- x86_64 release kernel build and frame-size gate passed, with zero functions
  at or above 8192 bytes.
- AArch64 target check passed with only the existing KI-1656 unused-function
  warning in `nt_debug_object`.
- Full x86_64 Fedora/systemd smoke reached `basic.target` at 5.347 seconds
  with no kernel fault signature.
