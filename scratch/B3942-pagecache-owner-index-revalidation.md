# B3942 — page-cache owner/index revalidation

Issue: KI-1681

Goal: replace the second `Ext4FrameStore::pages` tree lookup on a resident hit with a constant-time check that preserves exact mapping identity.

- [x] Reproduce the rejected shape: index-only rmap validation aliases the same page index across unrelated files.
- [x] Validate the complete `(FileRmap owner, page index)` tuple and add a positive-control collision test.
- [x] Run focused tests, optimized x86 survey, and aarch64 boot smoke.
- [x] Reject: both spinlocked and page-lock-only rmap validation wedge aarch64 systemd execve with interrupts disabled; no fast-path code merges.

Results:

- The initial safe owner/index helper upgraded a `Weak<FileRmap>` per hit: `pread_4k` -1.75%, but `pwrite_4k` +7.46%; rejected.
- Retaining the canonical `FileRmap` strongly removed that cost. Across three boots, median-of-boot medians changed `pread_4k` 290.488 -> 281.351 ns (-3.15%) and `pwrite_4k` 750.334 -> 754.061 ns (+0.50%).
- The spinlocked owner/index candidate and a follow-up atomic owner/index read under the page lock both hard-wedged aarch64 at the same point: two systemd `execve` workers remained runnable with interrupts disabled and zero context switches for 40 seconds. Logs: `/tmp/oxide-boot-smoke-arm-NZtE2Z.log` and `/tmp/oxide-boot-smoke-arm-kVnc5e.log`.
- Therefore page metadata is not sufficient proof of current `Ext4FrameStore` membership. A future O(1) design needs a store-owned published slot/generation (xarray-like identity) rather than inferring membership from the global frame rmap.

Benchmark artifacts: `/home/nd/ai/perf/B3942-owner-index` and `/home/nd/ai/perf/B3942-strong-owner`.
