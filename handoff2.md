# Ext4 and VFS maturity work

First command `git status --short` in /home/nd/oxide/kernel-B3657.
Branch B3658-ext4-correctness starts at main 9ec8271ce, PR7719.
Active user goal complete ext4/VFS maturity using Linux ownership and semantics.
CLAUDE.md remains policy. Existing compatibility matrix scratch/C1583-ext4-compatibility.md.

## Current batch

- All production owners frozen for integrated release build.
- Root owns epoll callback lock inversion repair, 30 unit and18 public-entry cases passed.
- locks owns boot/device superblock identity and read-only mount/media lifecycle,104 focused checks passed.
- blockio owns DIO/mapping/truncate/preallocation coherency,34 focused cases passed.
- armcache owns committed-prefix replay, read-error propagation, durability barrier and orphan failure retention,33 JBD2 and28 image cases passed.
- Issues KI0945, KI0976..KI0985 retain proof and remaining integration gaps.
- Root builds running /tmp/oxide-B3658-integrated-{x86,arm}.log.
- Reuse existing target/builds/mm-{x,a} compiled outputs and b3657-c9-{gx,ga} guest disks/ISO stages. No new clones or worktrees.
- Both guest disks were exercised during earlier faults. Verify persistence independently after guest shutdown.

## Next verification

Update existing ISO stages from integrated ELF, boot visible x86, open Nautilus and browse device root; verify repeated device mount uses same superblock/device and separate mount IDs.
Capture and inspect visible output, not serial markers alone. Exercise shader-cache reads and directory mutation for prior extent/stack faults.
Repeat applicable entry-point checks on ARM with4GiB. ARM RAM begins1GiB and therefore spans physical1..5GiB.
EFI topology now yields3930812KiB usable in guest; old fabricated1GiB removed.
Stop no active VM without capturing failure. GDB21681 was x86 replay; current process state must be rechecked.

## Scope remaining

Compatibility matrix still has332 unmapped KUnit registrations,65 unrun ext4 fstests and805 unrun generic candidates; applicability unclassified. A coverage gap does not prove missing behavior.
Continue journal format admission/fast-commit coverage, freeze/thaw clean-marker ordering, shutdown error propagation, remaining cache/mapping ownership and measured syscall/filesystem latency.
Do not mark full maturity achieved from this batch or a successful desktop boot.
User explicitly authorized redundant merge-check skips, full cleanup of inactive experiment folders, and parallel disjoint owners. Prior work merged and old branch deleted.
