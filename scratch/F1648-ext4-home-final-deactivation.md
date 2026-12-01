# F1648 ext4 home final deactivation

## Ownership defect

The ext4 final-unmount implementation was not the retained owner. A full ARM
GNOME shutdown released every task mount-namespace reference, but the cached
`/proc/<pid>/ns/mnt` inode still contained an owning `NsInode`. Following that
proc magic link created a second owning nsfs inode. This split lifetime model
did not match Linux: `fs/proc/namespaces.c` retains task/PID identity in the
proc inode and acquires the namespace only while `proc_ns_get_link` resolves
the link; the resulting nsfs inode owns the namespace until its own eviction.

Oxide now has the same division. `ProcNsLink` contains a weak task identity and
the namespace kind. `readlink` and link following resolve the task's current
owner at operation time. Only the followed nsfs `NsInode`, pidfd namespace
descriptor, or other explicit namespace descriptor retains the concrete
owner. There is no ext4-specific release path and no shutdown special case.

## Focused verification

The mount regression releases the task namespace while retaining the proc
link and asserts that the mount namespace and its mount tree are destroyed.
Restoring the old strong owner as a positive control made that exact assertion
fail; restoring the repair made it pass. All nine focused proc-namespace tests
passed. The x86_64 and AArch64 kernel target builds both passed.

## ARM graphical lifecycle

The normal-feature AArch64 guest used two Cortex-A72 CPUs and 4 GiB RAM. It
reached `graphical.target`, then received `systemctl poweroff` through the
serial control shell. Systemd deactivated and unmounted `/home`, reached
`umount.target`, completed final filesystem and block-device sync, and shut
down both virtio-blk devices. QEMU exited naturally with status zero; no host
kill qualified the run.

The independent host read after QEMU exit reported:

| Image | Superblock | `e2fsck -fn` |
|---|---|---:|
| `home-aarch64.img` | clean; `needs_recovery` clear; `orphan_present` clear | 0 |

The checker completed all five passes with 13/32768 files and 6386/131072
blocks. No host repair was applied. Serial evidence is
`/tmp/F1648-final-graphical-arm.log` for this run.

This closes the retained desktop owner qualification in KI-1037. It does not
claim broader crash/power-cut coverage or performance parity.
