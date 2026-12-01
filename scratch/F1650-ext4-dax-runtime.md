# F1650 ext4 DAX runtime closure

Date: 2026-12-01. Branch: `F1650-ext4-dax-runtime`.

## Failure and Linux-shaped owner

A fresh 256 MiB, 4 KiB-block ext4 image attached through the repository's
virtio-pmem topology reproduced a production x86 SMP2 panic while writing an
inode carrying the DAX flag:

`extent_rw/convert/initialize.rs:14: unwritten initialization requires a journal handle`

`rootfs/inode/dax.rs::prepare_page_locked` converted an unwritten extent after
the allocation transaction in `prepare_dax_blocks` had ended. The buffered
write path happened to call the same conversion while holding a handle, so the
callee's hidden precondition split transaction ownership by caller.

Linux 7.2-rc4 owns the corresponding transaction around DAX mapping allocation
and conversion in `ext4_dax_write_iter` -> `ext4_iomap_begin` /
`ext4_iomap_alloc`. Oxide now keeps the invariant at its one conversion owner:
`convert_unwritten_at_cached` joins an existing handle or opens a bounded
one-block conversion transaction before calling the shared inner operation.
There is no DAX-specific journal implementation.

The new `dax_style_cached_conversion_opens_its_own_handle` regression invokes
the cached conversion with no current handle, verifies handle balance, verifies
the unwritten extent becomes written, and verifies stale backing bytes are
zeroed before publication. Restoring the former precondition reproduces the
panic; the repaired test passes. Existing `test_handle_unwritten_init` also
passes.

## Focused verification

- `cargo test -q -p ext4 --lib dax_style_cached_conversion_opens_its_own_handle -- --nocapture --test-threads=1`: pass.
- `cargo test -q -p ext4 --lib test_handle_unwritten_init -- --nocapture --test-threads=1`: pass.
- x86_64 target kernel check: pass.
- AArch64 target kernel check: pass.
- `git diff --check`: pass.

No full filesystem suite was run.

## Real x86 SMP2 PMEM result

The rebuilt normal GNOME image booted with SMP=2 and the fresh PMEM image. The
guest reached GNOME Shell, then the privileged serial control plane performed:

1. mount ext4 with `dax=inode`;
2. create a file, persist the DAX inode flag with `chattr +x`, write, sync and
   reread `inode-dax-ok`;
3. unmount and remount the same medium with `dax=always`;
4. write, sync and reread `always-dax-ok`;
5. unmount and request an orderly poweroff.

The guest emitted `F1650_X86_DAX_PASS` exactly once. The input deliberately
split that token so command echo could not satisfy the check. No panic, fault,
SMPCALL stall, watchdog or soft lockup appears in
`/tmp/F1650-x86-dax-fixed.log`. Final filesystem sync, virtio-pmem shutdown,
`power_s5`, and QEMU exit status zero completed. Host `e2fsck -fn` completed all
five passes with status zero. Independent debugfs reads returned both payloads.

## ARM result and transport boundary

The same source passed the AArch64 target build. The rebuilt ARM SMP2 normal
image reached `graphical.target` and `GNOME Shell started`, emitted
`F1650_ARM_GRAPHICAL_PASS`, completed final sync/device shutdown, and exited
QEMU zero. No panic, fault, watchdog, soft lockup or SMPCALL stall appears in
`/tmp/F1650-arm-graphical.log`. Independent `e2fsck -fn` checks of ARM root and
home completed all five passes with status zero.

The installed `qemu-system-aarch64` rejects `virtio-pmem-pci` because that
binary exposes no virtio-pmem device model. It offers NVDIMM, but Oxide has no
ACPI/NVDIMM PMEM provider; substituting it would test neither the implemented
virtio-pmem transport nor ext4 DAX. ARM PMEM runtime is therefore recorded as
an emulator/provider infrastructure limitation, not simulated and not counted
as a DAX pass.

## Coverage disposition

This closes KI-0111's real DAX runtime and SMP2 graphical qualification. It
does not claim that unchanged fstests ext4/030, ext4/031 or ext4/047 ran. Their
matrix entries now record the proven PMEM/mount prerequisite and the remaining
journaling/inline-data workloads explicitly.
