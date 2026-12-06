# B3956 — inline page-cache publication validation

Issue: KI-1726.

Goal: remove ext4's second ordered resident-page lookup from every warm
buffered page transaction without weakening the pin, page-lock, and identity
revalidation protocol.

- [x] Audit every ext4 resident-page removal path.
- [x] Give the pinned PMM page a cache-owned publication bit, set under the
  resident index lock immediately before insertion and cleared under that lock
  before removal.
- [x] Route reclaim, invalidate, best-effort eviction, and final release
  through the same publication retirement invariant.
- [x] Resolve PageMeta once for page-lock acquisition and the post-lock
  publication test; do not replace one repeated index lookup with repeated
  metadata lookup.
- [x] PMM page-lock tests pass 5/5; ext4 full hosted suite passes 712/712.
- [x] Optimized x86_64 kernel builds and its frame-size gate passes with zero
  functions at or above 8192 bytes.
- [x] Machine code contains one BTree lookup and one PageMeta resolution on a
  successful cache hit; the publication test reads bit 18 from the same flags
  word used to acquire the page lock.
- [x] Pinned-image syscall survey completed 80/80 records with zero errors and
  `STAT_COST_DONE`.
- [x] Uncontended x86_64 systemd boot smoke passes on attempt one: reached
  `basic.target` in 11 seconds and answered the typed serial RX probe. An
  earlier attempt was discarded before admission because B3957 launched a
  sibling KVM guest during image staging.

## Performance

The comparison uses the current-main B3955 boot and the same 64 MiB ext4
image and survey source. Five 20,000-call rounds report median nanoseconds:

| call | B3955 main | B3956 | raw change | B3956 / Linux |
|---|---:|---:|---:|---:|
| `pread_4k` | 284.269 | 276.338 | -2.79% | 2.08x |
| `pwrite_4k` | 765.038 | 733.536 | -4.12% | 4.05x |

`gettid` changed from 59.229 to 57.436 ns. Normalized as operation/gettid,
`pread_4k` is flat (+0.24%) and `pwrite_4k` improves 1.13%. The absolute
cached-I/O cost after subtracting gettid improves 2.73% for pread and 4.21%
for pwrite. Linux reference medians remain 132.850 and 181.343 ns.

Artifacts: `/home/nd/ai/perf/B3956-pagecache-published`. The base image and
survey source SHA-256 values match B3955/B3952 respectively.

## Existing gate failures

The lane does not touch their owners: lint ratchet KI-1655; standalone test
build KI-1616/KI-1257; debug feature gate KI-1679; AArch64 normal build
KI-1656; x86 desktop-launch stack chain KI-1397/KI-1398. Hosted isolation
passes 185 crates; the x86 frame gate passes before the existing chain failure.
