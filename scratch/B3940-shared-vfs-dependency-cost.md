# B3940 — shared VFS superblock snapshot

Issue: KI-1683

Goal: remove repeated `Inode::i_sb()` lock and Weak-upgrade work inside one cached I/O operation without weakening detached-inode or unmount lifetime semantics.

- [x] Audit `i_sb` fan-out: 156 direct calls across 80 kernel source files.
- [x] Verify the direct-pointer reference shape and Oxide's busy-inode-after-unmount lifetime difference.
- [x] Reject an unsafe raw-pointer representation change until the superblock allocation lifetime is explicit.
- [x] Snapshot one pinned superblock in write admission and reuse it for size limits and timestamp/dirtying.
- [x] Reuse the mount superblock for read-atime policy and timestamp updates.
- [x] Add a positive-control test proving the timestamp layer consumes the explicit snapshot.
- [x] Pass focused VFS tests and both target checks.
- [x] Measure all 16 survey rows against B3938; merge only a stable net win with no material regression.

Two fresh-image, pinned-KVM surveys retained the predicted shared-path wins:

- run 1: `pread_4k` 315.434 -> 290.062 ns (-8.04%), `pwrite_4k` 810.277 -> 784.571 ns (-3.17%), `writev_null` +0.59%;
- run 2: `pread_4k` 315.434 -> 288.450 ns (-8.55%), `pwrite_4k` 810.277 -> 794.080 ns (-2.00%), `writev_null` +0.05%.

The first run's unrelated `getpid`/`poll_empty` outliers disappeared on rerun; 13 of 14 unaffected rerun controls were within 2.1% of B3938. `getuid` was the sole 4.02% outlier and had been +0.10% in run 1, so it is run noise rather than reachable-path cost. Artifact: `/home/nd/ai/perf/B3940-shared-vfs-dependency`.
