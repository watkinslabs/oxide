# Ext4 continuation handoff

Status: ACTIVE HANDOFF ONLY. Canonical plan and completion scoreboard remain `scratch/ext4.md`; this file contains no competing requirements.

## Current baseline

| Item | State |
|---|---|
| Canonical main | `acb8848cfeb0` (`B3900` / PR #8019 merged) |
| Active branch | `B3901-ext4-dax-mmap-qualification` |
| Active worktree | `/home/nd/oxide/kernel-ext4-dax-mmap` |
| Claim commit | `d55f08f79` pushed to `origin` |
| Boots | None; development boot smokes remain disabled |

## Completed immediately before this lane

| Result | Evidence |
|---|---|
| KI-1513 fixed | Polled ext4 writes retain the canonical swap-mutation token through device and filesystem completion; swap activation cannot expose raw ownership early |
| Positive control | Old path activates before device poll; repaired path blocks until queued write completion |
| Focused gate | 97/97 DIO, DAX-adjacent, swap, mmap/reclaim and writeback tests |
| Full ext4 gate | 1,512/1,512 |
| Architecture | x86 build passes; ARM remains externally red on three untouched `syscalls::nt_file_name` dead-code warnings |

## Remaining bounded ext4 groups

| Status | Group |
|---|---|
| ACTIVE B3901 | DAX fault/write and mmap/reclaim qualification |
| OPEN | BIGALLOC combinations |
| OPEN | Encryption/verity combinations |
| UNCLASSIFIED | Resize, atomic writes and mount-option combinations |

## B3901 scope

Outcome: independently qualify Oxide ext4 DAX fault/write and mapped-page reclaim lifecycles through the existing mapping, extent, orphan and durability owners; fix only reproduced defects; create no second state owner.

Reference already read: Linux 7.2-rc4 ext4 DAX read/write, DAX fault, mmap admission, swapfile mmap rejection and iomap completion behavior. Linux is behavioral reference only; implementation remains native Oxide OS.

Oxide owners already located:

- `crates/kernel/ext4/src/rootfs/inode/dax.rs`: DAX translation, shared-write preparation and persistent-memory copies.
- `crates/kernel/ext4/src/rootfs/inode/regular/file_ops.rs`: DAX read/write and mmap hooks.
- `crates/kernel/mm-vmm/src/address_space/fault/{file,write}.rs`: shared DAX fault and write-protect fault routing.
- `crates/kernel/syscalls/src/mmap_file.rs`: VFS file-backing adapter.
- `crates/drivers/drv-virtio-pmem/src/device.rs`: production DAX provider.

Current concrete question: build a bounded hosted DAX-backed ext4 fixture using the existing PMM test-frame facilities, or prove that the production-only physical aperture requires the already-recorded final virtio-pmem integration gate. Do not invent a fake second mapping owner. No B3901 production code or test has been written beyond the plan claim.

## Literal next commands

```sh
cd /home/nd/oxide/kernel-ext4-dax-mmap
git status --short
sed -n '1,140p' crates/kernel/ext4/tests/common/mod.rs
sed -n '1,120p' crates/kernel/ext4/tests/frame_coherency/shared_writeback.rs
sed -n '1,230p' crates/kernel/ext4/src/rootfs/inode/dax.rs
```

Then choose one fail-capable boundary control, demonstrate red before production edits, file/claim any reproduced issue, repair the canonical owner, and run only its focused cohort before the full integration gate.
