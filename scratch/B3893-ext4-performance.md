# B3893 ext4 performance

## Inputs

| Input | Value |
|---|---|
| Baseline | `ec79277c9d0c7ea951958a88a219fa3d6b7a4879` |
| Linux kernel | Fedora 6.19.14-108, SHA-256 `76fc31fad7d79dcfa29a7d2603d98171a3a57704bffa1734c510813b25bb1587` |
| Workload | Static `tools/perf/syscall-survey.c`, SHA-256 `15ff539bda447c52eca54c5e0c90be2059d14debb3bb3f5319237322ddc31185` including PID-1 wrapper |
| Machine | Q35/KVM, Haswell-v4, 4 vCPU, 4 GiB, host CPUs 2-5, no network or loaded security policy |
| Sampling | Five rotated rounds, 100 warmups then 20,000 successful iterations per operation |

## Result

All 80 operation batches completed on each kernel. `pwrite_4k` was the only operation to improve against the same-run Oxide baseline: 1,246.97 ns to 728.05 ns, 41.6%. Its Linux ratio fell from 8.07x to 4.71x. The other operations moved 3.2%-13.3% slower together; do not attribute their absolute ratio movement to this change.

Repeated delayed-allocation writes had reread the durable inode before the existing in-core delayed range rejected new reservation work. The repaired path first asks that canonical range owner whether every target block is already delayed. A new block still consults durable mappings. The planted control changes repeated same-block inode reads from one to zero and retains a positive new-block read.

Remaining syscall ratios are not ext4-specific evidence. Cached `pread_4k` is 3.88x while `/dev/null` `writev` is 6.87x, empty `poll` 2.74x and the message pair 3.58x. E4-08 closes only the reproduced ext4-owned regression; shared syscall, usercopy, VFS, MM and IPC performance remains with those owners.

Complete medians and ratios: `scratch/B3893-ext4-performance.csv`.
