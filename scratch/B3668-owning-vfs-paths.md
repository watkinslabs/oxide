# Owning path integration

| Status | Branch | Invariant / owner | Production users | Verification |
|---|---|---|---|---|
| IMPLEMENTED | B3668-owning-vfs-paths | VfsPath owns one mount pin and logical dentry reference; mount ID is derived | Nameidata current/root, task fs context, magic links and pathname syscalls | Detached dirfd, d_count balance and final teardown native cases pass |
| IMPLEMENTED | B3668-owning-vfs-paths | File derives identity from retained mount; owned-path factories bypass namespace relookup | openat, handle opens, NT open, path fds and internal open | x86 target check passes; final release builds pass;3 matched syscall cases pass on both guests |
| IMPLEMENTED | B3668-owning-vfs-paths | FsContext swaps coherent paths under state lock and releases displaced owners after unlock | chdir/chroot, fork/unshare, pivot task fixup | Exact scheduler remap rollback/success case passes |
| IMPLEMENTED | B3668-owning-vfs-paths | Pivot hands pre-retained exact old/new paths to task fixup after topology commit | Both pivot topology variants | 10 existing pivot relocation cases pass |
| IMPLEMENTED | B3668-owning-vfs-paths | Write admission, ID mapping and nodev derive from retained attachment | Open, setattr, truncate, permissions and xattrs | Detached readonly/ESTALE native case passes |
| IMPLEMENTED | B3668-owning-vfs-paths | Mount busy checks sample total actual references, including tree/syscall owners | Ordinary umount, propagation mirrors and expiry | 15 existing busy/expiry cases pass |
| IMPLEMENTED | B3668-owning-vfs-paths | Ordinary mntput clears expiry; umount lookup put preserves it | MountPin, VfsPath and umount syscall | Native expiry/no-expire case passes |

## Lock and lifetime edges

- Lookup snapshots clone existing pins under FsContext state lock; cloning takes reference atomics, never mount registry lookup. Namespace remap acquires replacement mounts before taking state lock and publishes both paths or neither.
- MountPin::by_id serializes initial publication lookup with MOUNT_WRITE; try_get cannot increment zero. Existing owners clone actual mounts after detachment, without an ID registry or resurrection path.
- Nameidata retains root/current paths; ordinary same-mount component advance changes dentry ownership without mount get/put on every component. Crossings acquire target pin before releasing source path. Final success transfers the current path rather than dropping an extra target reference.
- Final path release performs dput before mntput. Mount final put uses the existing reserved deferred cleanup owner; filesystem callbacks do not run under task/context or namespace writer locks.
- File construction and final release keep the existing inode/open-mode accounting and process cleanup owner. No new cache, mount registry, work queue or mirrored numeric identity.
- Internal whole-file reads retain the resolved path through backend I/O. Watch admission must retain the transient lookup path through mark installation; a persistent watch is an inode owner rather than a mount owner.

## Exit ownership reassessment

- Committed candidate b665e00cf was not booted: pre-boot call tracing found Task retained nonoptional FsContext through exit publication. Its x86 release build is obsolete qualification input, not a guest result.
- Task now owns an optional FsContext slot. Normal/fatal exits take/drop it after files and before namespace/task-work teardown and parent notification; shared CLONE_FS members retain independent references. Generic terminal barriers ensure native/helper publishers also detach before completion. A retained Task allocation cannot retain fs resources.
- Seven terminal entry sites were checked: syscall exit, fatal task termination, native/module kthread returns and three smoke kthreads. They reach the barrier in unlocked, IRQ-enabled process context. Final dput may sleep; no deferred cleanup system or second liveness flag was added.
- Proc status omits Umask once the slot is absent; remote mount views reject absent fs and KCMP_FS compares retained optional identities. Current getcwd uses the existing path-pair snapshot without cloning diagnostic strings.

## Evidence limits

Native targeted tests do not establish full compatibility or syscall performance. Current guest qualification is recorded below; fresh-media controls and retained-media defects remain separate evidence. Nine historical claims were reconciled; two publication rows and the known cloned-tree/accounting and persistence gaps remain open.

Final evidence:57 targeted native passes,3 same-input cases each on Linux/x86/ARM, actual native GNOME/Nautilus root frames on both. Sourceb25a65af0; x86 build2m11s, ARM2m23s. Poweroff x860, ARM143 after driver completion (known KI-1025), so ARM final poweroff unqualified. Old retained-media defects remain; no new inode/bitmap diagnostic IDs.9 stale claims reconciled,2 publication rows remain open. No full suite or speedup claim.
