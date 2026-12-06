# B3963 — ext4 multigrain write timestamps

Issue: KI-1747. Residual: KI-1748.

Ext4 advertised nanosecond timestamps, but each buffered write sampled fine
realtime and entered the filesystem timestamp hook even when the current clock
tick had already stamped the inode. The reference uses one coarse timestamp
per tick, suppresses equal mtime/ctime updates, and requests a distinct fine
stamp only after userspace observes mtime or ctime.

B3963 gives that contract one owner at each layer. Timekeeper publishes a
tick-maintained coarse realtime snapshot. Ext4 marks its superblock multigrain.
Stat latches the inode ctime query bit, while the write-time owner keeps the
last fine stamp as its floor until coarse realtime advances. Equal coarse
mtime/ctime bypass the filesystem update hook; a queried timestamp forces one
distinct fine stamp. `CLOCK_REALTIME_COARSE` now reads the same cached snapshot.

## Performance

Two production survey boots reused the byte-identical 64 MiB ext4 image and
unchanged survey source from B3962. All 160 records completed with zero errors.

| call | B3962 | B3963 pooled | change | Linux | B3963 / Linux |
|---|---:|---:|---:|---:|---:|
| `pwrite_4k` | 427.330 ns | 406.529 ns | -4.87% | 181.343 ns | 2.24x |
| `pread_4k` | 276.837 ns | 277.057 ns | +0.08% | 132.850 ns | 2.09x |
| `gettid` | 58.060 ns | 57.274 ns | -1.35% | 43.544 ns | 1.32x |

Other rows remained within -1.25%..+2.04%, except the ordinary
`clock_gettime` syscall at +4.46% (about 4 ns); the changed coarse branch is not
used by that workload, so no regression is attributed from these samples.

Artifact: `/home/nd/ai/perf/B3963-pwrite-mgtime`. Candidate kernel SHA-256:
`25ef89cf444036edd2b1cf7d8e7b38153ab535266abb80313712fa9ca39f087d`.

## Verification

- Focused multigrain test failed with the equal-time bypass disabled, then passed 6/6 restored.
- Timekeeper tests pass 65/65.
- Ext4 library tests pass 716/716; focused mtime image test passes 1/1.
- VFS library tests pass 432/433; the one failure reproduces on main and expects `READ` without the live `OPENED` bit.
- x86_64 and AArch64 production dependency checks pass; AArch64 reports the existing unused `nt_debug_object::exception` warning.
- Production survey completes 160/160 across two boots with zero syscall errors.
