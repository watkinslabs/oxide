# B3972 mmap accounting cost

Issue: KI-1664.

## Structural change

Linux updates `mm->total_vm` with `READ_ONCE`/`WRITE_ONCE` while the mmap
write lock serializes VMA geometry writers. Oxide kept the corresponding
fields atomic for lockless snapshots, but every anonymous one-page map/unmap
pair performed five locked read-modify-write instructions: virtual and
committed bytes on map and unmap, plus peak virtual bytes on map.

VMA geometry accounting now uses relaxed atomic loads and stores while the
address space's VMA tree is exclusively borrowed by its mmap writer. This
keeps one accounting source of truth and race-safe lockless observations while
matching Linux's serialized-writer update shape. RSS, page-table, fault and
other independently updated counters remain atomic RMWs.

The same ownership audit found that grow-down stack expansion changed VMA
geometry without charging virtual, committed or locked bytes. Stack growth
now charges the live expanded VMA under the same writer, and a regression test
pins virtual, committed and peak accounting.

## Measurement

The exact parent `e1027292e` and candidate were built as production x86_64
kernels. Eight parent/candidate boot pairs ran interleaved under KVM Haswell-v4,
with four vCPUs pinned to host CPUs 2-5 and a fresh reflink of the pinned 64 MiB
root image for every boot. Each kernel completed 640/640 survey rows with zero
errors and reached `STAT_COST_DONE`.

| mmap + munmap of one anonymous 4 KiB page | parent | candidate | change |
|---|---:|---:|---:|
| 40-round absolute median | 1193.331 ns | 1189.549 ns | -0.32% |
| median normalized to same-round `gettid` | 21.812x | 21.335x | -2.19% |
| ratio to pinned Linux median, 884.839 ns | 1.349x | 1.344x | -0.32% |

The other fifteen normalized survey medians ranged from -2.03% to +1.49%.
Artifacts, hashes, ISOs and raw serial logs are in
`/home/nd/ai/perf/B3972-mmap-accounting`.

## Verification

- `cargo test -p vmm`: 516 passed, 0 failed.
- Production disassembly of the exact parent contains the five locked VMA
  accounting RMWs. The candidate's map and detach accounting uses ordinary
  loads/adds/subtracts/stores and contains none. The parent is the positive
  control for the instruction scan.
- The VMA tree's mutable borrow is carried through every geometry-accounting
  update. `update_flags_range` now keeps one write guard across classification,
  mutation and locked-byte accounting instead of dropping and reacquiring it.
- Production x86_64 build passes. The direct production AArch64 build passes
  with the pre-existing KI-1656 unused `nt_debug_object::exception` warning;
  the warning-as-error wrapper rejects that untouched main-wide warning.
- The final concurrent smoke passed both arches on attempt 1: AArch64 reached
  responsive userspace in 26 seconds and x86_64 reached `basic.target` in 13
  seconds; both passed serial RX. A separate long-running GNOME guest was
  active, so this is functional stress evidence rather than uncontended timing
  evidence; syscall timing came from the earlier exclusive pinned campaign.

## Remaining cost

This removes unnecessary cache-line ownership operations but produces only a
small end-to-end gain. The remaining pair cost is dominated by VMA B-tree
mutation and the empty page-table-range walk; those are the next structural
owners, not accounting arithmetic.
