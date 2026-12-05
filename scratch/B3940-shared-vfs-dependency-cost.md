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
- [x] Measure all 16 survey rows against the safe B3937 baseline; merge only a stable net win with no material regression.

The initial B3938 comparison was discarded after `118424fd0` was proven to freeze systemd and reverted. Two fresh-image, pinned-KVM surveys on the repaired main retained the predicted shared-path wins against safe B3937:

- run 1: `pread_4k` 319.331 -> 294.064 ns (-7.91%), `pwrite_4k` 817.322 -> 750.334 ns (-8.20%), `writev_null` -0.42%;
- run 2: `pread_4k` 319.331 -> 290.488 ns (-9.03%), `pwrite_4k` 817.322 -> 765.172 ns (-6.38%), `writev_null` -0.46%.

No measured row regressed materially in both runs; `poll_empty` was the largest rerun increase at +2.35% after +0.94% in run 1. Artifact: `/home/nd/ai/perf/B3940-fixed-main`.
