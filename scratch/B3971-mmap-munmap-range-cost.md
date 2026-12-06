# B3971 mmap/munmap retirement cost

Issue: KI-1664.

## Structural change

An exact one-VMA `munmap` transferred the owned 184-byte `Vma` from the tree
into a fresh `Vec<Vma>`. The vector's first push allocated heap storage even
though the normal case retires exactly one mapping. Linux batches detached
VMAs in its maple-tree teardown state rather than allocating per detached
entry.

`RetiredVmas` now retains one detached VMA inline and allocates overflow
storage only when a transaction actually removes multiple VMAs. It is the one
retirement path used by munmap, MAP_FIXED replacement, mmap-view rollback and
mremap. Accounting and backing release still occur in address order after the
mmap write guard is released.

## Measurement

The exact parent `682908470` and candidate `a0d1f1601` were built as production
x86_64 kernels. Four old/new boot pairs ran interleaved under KVM Haswell-v4,
four vCPUs pinned to host CPUs 2-5, with a fresh reflink of the pinned 64 MiB
root image for every boot. Each kernel completed 320/320 survey rows with zero
errors and reached `STAT_COST_DONE`.

| mmap + munmap of one anonymous 4 KiB page | parent | candidate | change |
|---|---:|---:|---:|
| 20-round absolute median | 1255.275 ns | 1174.380 ns | -6.44% |
| median normalized to same-round `gettid` | 22.176x | 21.057x | -5.05% |
| ratio to pinned Linux median, 884.839 ns | 1.419x | 1.327x | -6.44% |

The other fifteen survey medians ranged from -3.44% to +3.63%; no unrelated
operation moved beyond that boot-noise band. Artifacts, input hashes, ISOs and
all raw serial logs are in `/home/nd/ai/perf/B3971-inline-retirement`.

## Verification

- `cargo test -p vmm`: 516 passed, 0 failed.
- New tests prove one retirement stays inline and multi-VMA retirement retains
  every entry in address order. Positive control forced the first entry into
  overflow: the one-VMA test failed, then passed after restoration.
- Existing backing-release tests pass, including MAP_FIXED rollback, failed
  mremap and release-after-unlock ordering.
- Production x86_64 build passes. Production AArch64 build passes with the
  pre-existing KI-1656 unused `nt_debug_object::exception` warning; the
  warning-as-error wrapper rejects that untouched main-wide warning.
- After merging current main, the final concurrent smoke passed both arches
  on attempt 1: AArch64 reached responsive userspace in 25 seconds and x86_64
  reached `basic.target` in 11 seconds; both passed serial RX.

## Remaining cost

The pair is now 1.33x Linux, not 1x. The remaining executed common path still
walks an empty page-table range, mutates the BTree VMA index and performs five
locked accounting RMWs across map and unmap. Those are separate ownership and
data-structure decisions; this lane does not bypass their ordering or create a
second accounting source of truth.
