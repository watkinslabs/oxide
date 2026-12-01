# F1647 ARM shutdown persistence

Source commit `8dc586f084af32d7cb8e6963689e47fc3da4613c` was built for
`aarch64` with the normal feature set.  The existing canonical images were
reused; no image was copied or repaired.  QEMU used two Cortex-A72 CPUs and
4 GiB of RAM.

The guest reached `graphical.target`.  From the serial debug shell it wrote
`root-F1647-final` to `/var/tmp/f1647-root-final` and `home-F1647-final` to
`/home/f1647-home-final`, called `sync`, and requested `systemctl poweroff`.
The shutdown unmounted `/home`, reached `umount.target`, performed the final
filesystem/block-device sync, shut down both virtio-blk devices, and powered
off.  QEMU exited without a host kill or timeout.  No scheduling-while-atomic,
watchdog, ext4, or block I/O error was emitted in the final run.

Independent host reads after QEMU exit produced:

| Image | `debugfs` payload | `e2fsck -fn` | Superblock state |
|---|---|---:|---|
| `root-aarch64.img` | `root-F1647-final` | 0 | clean, journalled, `needs_recovery` clear |
| `home-aarch64.img` | `home-F1647-final` | 0 | clean, journalled, `needs_recovery` and `orphan_present` set; orphan file clean |

This qualifies retained-data persistence across an actual ARM orderly
shutdown.  It does not qualify final home journal-marker deactivation;
KI-1037 remains open for that distinct contract.  KI-1130 retains the earlier
non-reproducible scheduling-while-atomic observation because neither the
debug-preempt reproduction nor this final normal-feature run identified an
owner.

Serial log: `target/boot-logs/aarch64-20261201-055556.log` in the verification
workspace.  Offline checker outputs were captured as
`/tmp/F1647-{root,home}-fsck.txt` during the run.
