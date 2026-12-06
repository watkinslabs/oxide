# B3962 — allocation-free delayed coverage

Issue: KI-1746. Residual: KI-1747.

The hot buffered-overwrite path asked whether its logical blocks already had
delayed-allocation ownership before deciding whether it needed the inode image.
`DelayedBlocks::covers` answered by calling `Intervals::overlaps`, which
allocated and filled a `Vec<Range<u64>>` on every write. The interval map is
canonical: insertion merges overlapping and adjacent ranges. Complete coverage
therefore requires only the predecessor interval at `range.start` and a check
that its end reaches `range.end`.

B3962 moves that predicate onto `Intervals` as one allocation-free B-tree
predecessor query. This is the same structural shape as Linux ext4's extent
status lookup: query the indexed extent covering the logical block, rather than
materializing every overlap.

## Attribution

A temporary `debug-syscost` candidate placed feature-gated spans around the
hot pwrite owners. Across 100,500 samples, the stable averages were:

| phase | average |
|---|---:|
| delayed-allocation coverage | 89 ns |
| atomic 4 KiB user copy | 68 ns |
| VFS mtime/ctime update | 52 ns |
| VFS write/freeze admission | 34 ns |
| swap mutation release | 26 ns |
| page lookup/lock | 24 ns |
| dirty publication | 23 ns |
| invalidate admission | 21 ns |

The empty-span floor was approximately 7 ns. The diagnostic instrumentation
was removed before the production build. Artifact:
`/home/nd/ai/perf/B3962-pwrite-phase-attribution`.

## Performance

Five rotated 20,000-call rounds reused B3961's byte-identical 64 MiB ext4
image and unchanged survey source. All 80 records completed with zero errors.

| call | B3961 | B3962 | raw change | Linux | B3962 / Linux |
|---|---:|---:|---:|---:|---:|
| `pwrite_4k` | 490.389 ns | 427.330 ns | -12.86% | 181.343 ns | 2.36x |
| `pread_4k` | 276.365 ns | 276.837 ns | +0.17% | 132.850 ns | 2.08x |
| `gettid` | 57.194 ns | 58.060 ns | +1.51% | 43.544 ns | 1.33x |

Normalized as `pwrite/gettid`, pwrite improves 14.16%. After subtracting
`gettid`, the remaining write cost falls 433.195 to 369.270 ns (-14.76%).
Every unrelated survey median remained within -2.26% to +2.35%.

Artifact: `/home/nd/ai/perf/B3962-pwrite-delalloc-cover`. Candidate kernel
SHA-256: `7ae0d469673e2b8c06ea34f5b5df350397e26678d4eda640f6c623362d07fcfa`.

## Verification

- New interval boundary and gap tests pass 2/2.
- Full ext4 hosted suite passes 716/716.
- The unchanged production survey completes 80/80 with `STAT_COST_DONE` and
  zero syscall errors.
- x86_64 optimized target build and frame gate pass: 21,119 functions scanned,
  zero frames at or above 8192 bytes, largest frame 6888 bytes.
- The aarch64 target build reaches the existing KI-1656 warnings-as-errors
  failure in untouched `nt_debug_object::exception`; this branch changes only
  ext4 interval lookup and scratch evidence.
- Final dual-architecture smoke passes on attempt one: ARM reaches responsive
  userspace in 23 seconds and x86 reaches `basic.target` in 11 seconds; both
  answer the typed serial RX probe. Both ignore the power button and are killed
  by the harness, so no clean-shutdown or retained-media claim follows.
