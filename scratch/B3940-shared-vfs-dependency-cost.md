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
- [ ] Measure all 16 survey rows against B3938; merge only a stable net win with no material regression.
