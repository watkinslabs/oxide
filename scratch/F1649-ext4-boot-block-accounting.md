# F1649 ext4 boot block accounting

KI-0024 recorded that every boot leaked approximately 48–50 allocated block
runs at the head of each of the final approximately 14 groups, without an
owning inode. The report came from a 2026-08-30 x86 image and did not reproduce
in the existing native allocator fixtures.

The current failure no longer reproduces. Two normal-feature SMP2 graphical
boots exercised the current composed ext4 root and home images:

| Architecture | Workload and shutdown | Independent read-only result |
|---|---|---|
| AArch64 | GNOME reached `graphical.target`; orderly poweroff; QEMU natural exit 0 | root `e2fsck -fn` completed all five passes, exit 0 |
| x86_64 | GNOME Shell rendered; orderly poweroff reached final sync, both virtio-blk shutdown callbacks and `power_s5`; QEMU natural exit 0 | root and home `e2fsck -fn` each completed all five passes, exit 0 |

The clean x86 root reports 90657/156416 files and 1067495/1687040 blocks. The
clean ARM root reports 89581/154800 files and 851332/1453312 blocks. Neither
checker reports unowned blocks, bitmap differences, group-summary differences,
or any of the historical late-group runs. No host repair was applied.

The first x86 observation in this lane used a marker that the guest did not
emit and was host-terminated during shutdown; it is not qualification. The
final run used the observed GNOME Shell startup as its workload boundary and
required natural QEMU exit. Its serial evidence is
`/tmp/F1649-x86-accounting-final.log`; the ARM lifecycle evidence is retained
by F1648.

This closes the historical boot-block leak as not reproducible on current
production media across both architectures. It does not attribute the old
failure to a specific superseded commit and does not claim allocator
performance improvement.
