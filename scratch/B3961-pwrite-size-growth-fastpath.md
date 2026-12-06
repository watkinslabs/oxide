# B3961 — buffered-overwrite size fast path

Issue: KI-1745. Residual: KI-1746.

Both ext4 buffered-write paths previously entered `publish_size_max` after
every successful copy. A hot overwrite therefore repeated maximum/store
publication across `Ext4FileData`, `Ext4FrameStore`, and the VFS inode even
though the write ended below the already-authoritative VFS `i_size`.

B3961 tests the copied end against `inode.size()` and enters the complete
growth protocol only for an extender. Concurrent extenders remain monotonic:
an end beyond the currently published VFS boundary still performs all three
publications. Ordinary overwrites remain entirely on the page-cache path.

## Performance

Five rotated 20,000-call rounds reused B3960's byte-identical 64 MiB ext4
image and survey source. All 80 records completed with zero syscall errors.

| call | B3960 | B3961 | raw change | Linux | B3961 / Linux |
|---|---:|---:|---:|---:|---:|
| `pwrite_4k` | 506.765 ns | 490.389 ns | -3.23% | 181.343 ns | 2.70x |
| `pread_4k` | 274.505 ns | 276.365 ns | +0.68% | 132.850 ns | 2.08x |
| `gettid` | 57.212 ns | 57.194 ns | -0.03% | 43.544 ns | 1.31x |

Normalized as `pwrite/gettid`, the gain is 3.20%. After subtracting `gettid`,
the remaining write cost falls 449.553 to 433.195 ns (-3.64%). No surveyed
operation regressed by more than 10%.

Artifact: `/home/nd/ai/perf/B3961-pwrite-size-guard`. Candidate kernel
SHA-256: `433e1340a66ca707d6e47077e6b608101875b8fcdcd1d4be537c8b8f05685126`.

## Rejected next owner

A second candidate moved the filesystem-block dirty mask into the stable PMM
page metadata and used it as an already-dirty fast check before the ordered
BTree index. Its clear/redirty protocol followed page and mapping exclusion;
the fast-return predicate's positive control failed when forced back through
the index, then passed restored. PMM metadata tests passed, ext4 passed 715/715,
and the unchanged survey completed 80/80.

That candidate measured `pwrite_4k` at 488.759 ns: -0.33% raw, but +0.39%
after normalization to its 56.780 ns `gettid`. It was removed. Dirty-index
locking is not a demonstrated dominant owner for this workload. Artifact:
`/home/nd/ai/perf/B3961-pwrite-dirty-fastpath`.

## Verification

- Ext4 hosted suite: 714/714 on the retained candidate.
- x86_64 and aarch64 target checks pass; ARM retains the existing KI-1656
  unused-function warning.
- x86_64 optimized frame gate passes: 21,119 functions scanned, zero at or
  above 8192 bytes.
- Final dual-architecture smoke passes on attempt one: ARM reached responsive
  userspace in 23 seconds and x86 reached `basic.target` in 11 seconds; both
  answered the typed serial RX probe. Both ignored the power button and were
  killed by the harness, so no clean-shutdown or retained-media claim follows.
- PMM full-suite pageout failures reproduce unchanged on clean main and are
  tracked by KI-1734; focused changed metadata tests passed before rejection.
