# B3973 mmap page-table range cost

## Outcome

`zap_vma_leaves` now follows Linux's level-aware zap shape: the page-table
walker returns the end of an absent descriptor's extent, so teardown skips the
whole hole instead of repeating a four-level walk for every 4 KiB address.
The cost changes from O(virtual pages) to O(page-table nodes + mapped leaves).
Present leaves retain the existing TLB-gather flush-before-free ordering.

The first candidate only removed 64 eager gather-buffer stores. Production
assembly proved the stores disappeared, but eight paired boots measured a
2.61% gettid-normalized 4 KiB regression, so that patch was rejected and is
not in the branch.

## Performance

Exact current-main parent `8f677e908` versus candidate `2b9000b00`, x86 KVM,
eight alternating pairs, five 20,000-call rounds per boot:

| Workload | Parent | Candidate | Change |
|---|---:|---:|---:|
| mmap+munmap 4 KiB | 1250.804 ns | 1253.360 ns | +0.20% |
| gettid-normalized | 21.0198x | 21.0592x | +0.19% |

The median of the eight paired normalized deltas was -0.16%. All 1,280 survey
records completed with zero errors; the other 15 syscall medians stayed within
-1.10% to +1.77% raw. The 4 KiB common path is therefore neutral, not claimed
as a speedup. Against the pinned Linux 884.839 ns result it remains 1.416x.

A disposable static PID-1 probe measured untouched mappings over four paired
boots (five rounds per boot):

| Sparse mapping | Parent | Candidate | Result |
|---|---:|---:|---:|
| 4 KiB | 834.808 ns | 832.915 ns | 1.00x |
| 2 MiB | 6.540 us | 3.199 us | 2.04x faster |
| 1 GiB | 2.737 ms | 7.291 us | 375.34x faster |

Artifacts are in `/home/nd/ai/perf/B3973-current-main` and
`/home/nd/ai/perf/B3973-range-walk-fastreturn`.

## Verification

- HAL page-table tests: 143/143 pass. The new positive control proves an
  absent L2 descriptor advances by 2 MiB and a present L3 leaf is removed.
- PMM TLB-gather tests: 8/8 pass, including batch-boundary and
  remote-shootdown-before-free ordering.
- Exact current-main x86 release kernel build: pass.
- `syscall` architecture-number library: 299/299 pass, including exhaustive
  AArch64 collision and unassigned-number tests.
- `syscalls` library excluding the pre-existing hanging `clone_cgroup` module:
  candidate and clean main both report 3563 pass, 14 fail, 12 filtered. The
  same 12 clone/cgroup tests hang on clean main when run alone and serially.
- The full all-target syscall gate also fails on clean main because NT window
  fixtures reference removed `message_queue` APIs.
- AArch64 release reaches `syscalls` and fails on the untouched
  `nt_debug_object::exception` dead-code warning. No B3973 file participates in
  that diagnostic.

