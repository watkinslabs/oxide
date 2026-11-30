DRAFT 2026-08-28. Dep: `docs/02`, `docs/03`, `docs/07`, `docs/08`, `docs/16`, `docs/17`, `docs/39`, `docs/42`, `docs/43`.

# ext4 program

## 1

One ext4 program owns the remaining ext4 correctness, compatibility, performance, and test work. The reference tree is the authority for Linux behavior. `scratch/known_issues.md` is the issue ledger; IDs in this plan are the canonical ext4 work items. Historical rows remain evidence, but this inventory controls status. B3658 reopened ownership and durability items after reproduced failures. The case-level coverage source is `scratch/C1583-ext4-cases.csv` with current qualification in `scratch/C1583-ext4-compatibility.md`.

No item closes on a parser change alone. Each closes only when the Linux-shaped owner exists, focused tests pass, the relevant image test passes, both architecture checks pass, and the same smoke milestone passes on x86_64 and aarch64.

## 2 — master inventory

Counted inode reconciliation KI-1026 (B3663): one `InodeHold` owns one canonical i_count reference, with explicit adoption/acquisition and Drop→iput. Owning inode-op/root/iget results use this type; borrowed memory Arcs remain distinct. Dentry publication consumes one hold, including existing-alias/collision/error paths. Remove manual compensating puts after migrating callers. Classify dynamic and stored provider branches individually; never infer ownership from filesystem type. Persistent stores retain memory; their builder births must be balanced separately from returned holds. No broad Arc→counted conversion or new error/credential registry. Mask topology and mapped File repairs retain their separate owners.

| Status | Branch | Owner | Change | Focused proof |
|---|---|---|---|---|
| IN-PROGRESS | B3663-mapped-file-lifetime | armcache | VFS counted token, acquiring API, dentry/root transfer, error/race release; no provider/ABI edits | Cold unlink without holder; held-file unlink; repeated tmpfs aliases and lookup contenders |
| IN-PROGRESS | B3663-mapped-file-lifetime | blockio | Filesystem producers classify births/iget versus borrowed storage at every return; no VFS/ABI edits | Reuse same boundary cases; no independent kernel builds |
| IN-PROGRESS | B3663-mapped-file-lifetime | root | Syscall/boot consumers, eliminate duplicate lookup notification and manual ownership compensation; integration only | Compile affected native targets, selected lifecycle cases, then one combined build/boot per architecture |


| ID | Priority | Current gap | Depends on | Exit evidence |
|---|---|---|---|---|
| E4-00 | DONE | The ext4 baseline and fixture ownership are frozen. The package suite passes in parallel, all workspace test targets build independently, and the real-root workloads use the caller-selected image without shared mutable fixtures. | baseline | 375 unit tests plus image suite; 177 isolated workspace test-target builds; serial real-root workload on both GNOME images |
| E4-01 | DONE | Owned concurrent block reads are the ordinary ext4 file-read path. The focused concurrency harness, byte-for-byte real-image reads, serial 7/7 real-root workloads on both arches, target checks, and current boot smokes are green. | E4-02 | concurrent read stress, serial 7/7 real-root workload on both arches, byte-for-byte image validation, no boot regression |
| E4-02 | IN-PROGRESS | B3658 extent-root lifetime repair and stale-frame read qualification remain under KI-0974. Metadata/frame ownership has canonical shared reads, generation fencing, frame-identity retry, failed-owner retry, and first-completion retention. The synchronous metadata-read contract has no cancellation point: the owner waits for completion, publishes the result, then removes in-flight ownership. | baseline only | one cache/request ownership model, injected completion/error tests, no stale-frame publication; cancellation is not part of this synchronous contract |
| E4-03 | IN-PROGRESS | B3658 live-size, dirty-prefix, and mapping-change qualification remains under KI-0976, KI-0977 and KI-0982. Canonical size publication and short-fill retry handling are in place. The complete ignored real-root harness passes serially on both GNOME root images, including VFS journald writes, merged-usr symlink walks, metadata churn, and remount checks; x86 full GNOME/Firefox and ARM SMP=2 graphical resolver checks pass. | E4-02 | serial 7/7 real-root workload on both arches; provenance identifies the failing boundary; live GNOME read survives |
| E4-04 | IN-PROGRESS | B3658 committed-prefix, replay read-error and orphan restart qualification remains under KI-0978, KI-0979 and KI-0984. Journal replay stale-cache `EIO` is fixed and quota replay coverage is present. The complete ignored real-root harness passes serially on both GNOME root images, including batched journald persistence, writeback, and remount checks. A real dconf database overwrite and a newly allocated dconf database both survive frame-cache writeback, journal flush, and remount. | E4-02, E4-05 | serial 7/7 real-root journal workload on both arches, crash/replay matrix, real dconf allocation/write/persistence |
| E4-05 | IN-PROGRESS | B3658 recovery barriers, ordered-data lock lifetime and final clean-state publication remain under KI-0980, KI-0988 and KI-0992. Retained pending checkpoint images, coalescing, journal-space accounting, and clean-publication state are implemented. Journal commit records use a distinct device-write phase. The crash/replay matrix covers torn commit, descriptor, data, publish, and checkpoint boundaries; quota replay and write-amplification coverage are green. | E4-01, E4-02 | 18 journal image tests, 5 quota replay tests, 40-page writeback at 0.25 device writes/page, batched-create accounting, repeated boot/perf evidence |
| E4-06 | IN-PROGRESS | Journal-format admission and feature-specific recovery remain open under KI-0986. Async journal commit option and JBD2 ordering owner are implemented and validated. Shared crash/replay coverage is tracked under E4-05. | E4-01, E4-05 | option validation and async commit ordering complete; shared crash/replay matrix under E4-05 |
| E4-07 | IN-PROGRESS | B3658 dirty KEEP_SIZE, unwritten EOF and allocation-failure conversion qualification remains under KI-0985, KI-0991 and KI-0996. Exact physical preallocation ownership, failed-claim rollback, contiguous locality-tail consumption with Linux-style size re-bucketing, Linux's `fls(len)-2` average-fragment buckets, the bounded three-order best-available scan fallback, bounded multiblock extent selection, and inode-PA release on truncate, punch-hole, range shifts, final orphan eviction, last-writer release, ENOSPC discard, and mount teardown are covered. | E4-01, E4-02, E4-05 | allocator model tests, fragmentation/failure tests, e2fsck-clean images, full ext4 matrix |
| E4-08 | IN-PROGRESS | One device-keyed superblock and running transaction serve boot and ordinary mounts. Ordinary creates join handles; fsync and explicit durability boundaries publish ordered data and metadata. B3658 measures 100 creates before fsync at 100 commits/101 flushes before repair and zero commits/flushes after repair; one fsync commits all names durably. Unchanged directory-population reference case took 520 seconds before this policy repair. Controlled repaired guest timing and end-to-end lock qualification remain open under KI-0945, KI-0992, KI-0993 and KI-0994. | E4-01, E4-02 | Native transaction counters, independent durable-name recovery, unchanged workload timing and both-architecture mount/desktop entry points |
| E4-09 | DONE | `inode_readahead_blks` warms a Linux-bounded inode-table window through the canonical metadata cache and excludes each group's `bg_itable_unused` tail. The ext4 address-space readahead worker is exercised against both real GNOME root images and publishes multiple resident file pages. | E4-01, E4-02 | cold-lookup/image coverage, async ownership integration, both-arch target checks, boot-smoke and perf comparison |
| E4-10 | IN-PROGRESS | Ext4 owns synchronous `O_DIRECT` and polled io_uring I/O through canonical extent/indirect mapping, allocation, cache invalidation, and durability owners. Inline-data and legacy-indirect mutation are covered. DAX now has Linux-shaped mount policy, shared-only mmap/page-mkwrite, direct byte I/O, virtio shared-memory transport handoff, and a kernel-target virtio-pmem block/DAX provider with config fallback and probe-failure cleanup. Provider tests, both-arch checks, and real PMEM image mounts with `dax=inode` and `dax=always` pass on SMP=1; strict harness runs now also prove DAX writes and PMEM flush completion. Final SMP=2 GNOME/runtime and AArch64 graphical evidence remain open. | E4-01, E4-02 | final SMP=2/AArch64 runtime closure and boot evidence |
| E4-11 | IN-PROGRESS | B3658 reserved-inode rejection and crash-record membership qualification remains under KI-0989 and KI-0990. Bitmap prefetch, ext4 external-xattr mbcache sharing/refcounting, Linux EA-inode values with reusable hash-indexed hidden inodes, and Linux orphan-file slots are wired and covered; `nombcache`/`no_mbcache` disables external-block sharing. | E4-02, E4-07 | EA-inode image round-trip/sharing and full ext4 matrix pass; real Linux-image compatibility remains in runtime closure |

E4-10 status correction (B2979): multi-block inline regular-file conversion is
covered. Legacy indirect inodes preserve the legacy pointer tree for mapped
writes, direct/single/double/triple branch geometry, direct/single/double
allocation, truncate, punch-hole, and keep-size fallocate; a mounted-image
triple-indirect chain is also read through the same mapper. DIO now uses the
same inode-aware mapping and zero-prepares legacy holes, and nodelalloc no
longer rejects legacy inodes before writeback. DAX provider and byte-I/O owners
are implemented; real-image validation remains open.
This correction supersedes the stale E4-10 wording in the inventory row above:
multi-block inline conversion and legacy-indirect mutation are covered by
canonical owners. Collapse/insert range remains extent-only, matching Linux;
the remaining E4-10 closure item is DAX real-image and final boot evidence.

E4-10 status update (B3015): DAX is no longer parser-only refusal. The block
device owns a bounded persistent-memory aperture, partition devices preserve
its offset, ext4 persists and exposes the inode DAX flag, and the VMM has a
shared-only DAX frame hook so private mappings retain copy-on-write semantics.
Virtio-pmem now owns the Linux virtio-pmem region/config discovery, flush
request format, block registration, DAX region publication, bounded polled
completion, and DMA/frame cleanup on failed probe and removal. Real PMEM image
mounts with both `dax=inode` and `dax=always` pass on SMP=1; final SMP=2
runtime evidence remains a scheduler-lane issue.

E4-10 status update (2ecc04b33): PMEM's queue-only polling profile is now
restricted to transports with no queue-zero interrupt owner, and the block
major allocator reserves the fixed virtio-blk major before dynamic PMEM
registration. A PMEM-enabled SMP=2 boot publishes vda/vdb, mounts the root
ext4 filesystem, and reaches network-online.target. Real PMEM image mounts
with both `dax=inode` and `dax=always` pass on SMP=1; final SMP=2 runtime
evidence remains a scheduler-lane issue.

E4-10 identity update (current branch): a fresh instrumented SMP=2 GNOME boot
reproduced the page-cache failure as `[FILL-ERR lock-cache-page ino=89925
page=0]` after an inode slot had been recycled. The canonical frame-store index
was keyed only by raw inode number, so a still-live old page store could be
returned to a new inode incarnation. Linux binds `address_space` to the
in-core inode; the owner now keys the store by `(ino, i_generation)`. The
hosted regression proves same-generation reuse and cross-generation
separation. A fresh fixed SMP=2 debug boot reached GNOME Shell at 18.094s;
`colord` and `fwupd` started successfully, with no fill diagnostics or early
EIO cascade. Remaining E4-10 closure is the final DAX/runtime matrix and
AArch64 graphical evidence.

E4-10 PMEM transport update (current branch): the PCI handoff no longer
notifies an empty request queue. Linux's child driver owns the first
notification together with its published descriptor; virtio-pmem/QEMU treats
an empty notification as a malformed flush request and marks the device
broken. The strict x86_64 SMP=1 harness now proves `/dev/pmem1`, `dax=inode`,
`dax=always`, DAX writes, and successful PMEM flush completions (`ret=0`).
The hosted ext4 suite remains 407/407. Final SMP=2 and AArch64 graphical
evidence remain open.

E4-10 runtime probe (2026-08-30): a clean x86_64 SMP=1 PMEM boot reached
GNOME Shell, reported an active IPv4 DNS scope, passed five D-Bus
`resolve1` Pings, and passed positive and negative DNS queries. In that boot,
`systemd-oomd` received a transient `EIO` on its first spawn and systemd
retried it successfully; this is retained as runtime reliability evidence,
not clean-boot closure. A separately instrumented writeback run reproduced
D-Bus timeouts while serial fsync/block diagnostics were enabled; those
diagnostics are not production behavior but remain useful for the outstanding
scheduler/writeback stress audit.

Real-root ext4 workload evidence (2026-08-30): the ignored seven-test
workload passed against both `gnome-x86_64-root.img` and
`gnome-aarch64-root.img`. Each run covered batched journal creation, a
1,200-directory/15,600-operation metadata churn phase, remount persistence,
merged-usr systemd symlink walks, VFS-path journald writes, frame-cache
coherency, and udev directory creation. This closes the real-image ext4
workload evidence gap; it does not close E4-08 performance or E4-10 DAX
SMP/runtime evidence.

E4-10/E4-08 status update (B3016): the shared page-cache owner now follows
Linux's `page_mkwrite` dirtying boundary. Read-side `shared_frame` lookup no
longer marks clean pages dirty; shared-write admission does. Frame-coherency
image coverage is 13/13, and an instrumented GNOME x86_64 SMP=1 boot reaches
GNOME, colord, and fwupd without fill diagnostics. The AArch64 run reached
normal userspace services but did not reach the graphical milestone before its
timeout; this remains runtime evidence to repeat, not a closure claim.

E4-12 status update (B3016): `INCOMPAT_LARGEDIR` is now admitted and the
existing htree owner descends and grows through the third-level layout used by
Linux. Unknown incompatibility bits remain refused. A full third-level root
still returns `DirFull` until the format's maximum-depth/large-directory
stress harness is present.

E4-10 status update (B2989): inline data is also converted before fallocate,
punch-hole, and truncate, so those operations cannot dispatch inline payload
bytes to the indirect-pointer owner. The focused inline-image operation test
and the full ext4 suite pass on merged main.

E4-10 status update (B2990): polled DIO now admits device-aligned offsets and
lengths, translates sub-filesystem-block ranges to the correct device sectors,
and delegates partial writes into unwritten extents to the synchronous RMW
owner. Deferred-device image coverage and the full ext4 suite pass.

E4-03/E4-10 runtime update (B2995): the current merged main passes a real
GNOME userspace probe on x86_64 and AArch64 with SMP=1. The probe requires
active `gdm.service` and a running `gnome-shell`, then the harness also proves
serial RX. Basic boot and both architecture checks remain green. Whole-boot
performance closure is still separate and requires a comparable instrumented
sample.
| E4-12 | DONE | Legacy options without consumers are refused explicitly; generic VFS tokens remain pass-through. | baseline only | known unowned ext4 options refuse |
| E4-13 | DONE | All ext4 e2fsck image fixtures use PID/sequence-unique temporary paths and clean up after each run; the large allocator harness uses a per-process directory, and serial/parallel runs agree. | baseline only | isolated fixture ownership; parallel and serial suites agree |
| E4-14 | DONE | The previously reported ARM sysinit EIO/SIGBUS event did not reproduce in the controlled ARM boot-smoke run; userspace answered the systemd probe and the serial RX probe passed in 22 seconds. | E4-02, E4-03 | controlled ARM boot-smoke evidence; retain broader ARM desktop validation under E4-03 |
| E4-15 | DONE | Controlled GNOME/SMP=1 comparison, phase attribution, and repeatability evidence are recorded. The result remains within harness variance and is not credited as a whole-boot gain; the dominant remaining resolution cost is parent-lock contention. | E4-01 through E4-05 | saved baseline, phase metrics, repeated runs, comparison report |

E4-10 current implementation evidence: ext4 regular files expose one
filesystem-owned `submit_direct`/`iopoll` path for extent-backed polled reads
and the safe subset of writes. In-file holes are journal-mapped as unwritten
before a queued write, then converted only after device completion. It takes the Linux-shaped invalidate/read-side
preparation, writes device-owned polled block requests, represents holes and
unwritten extents as zero-filled aggregate regions, and completes through one
inode DIO lifetime owner. Polled write completion that can invalidate the
canonical frame cache is handed to process-context work; allocation,
unwritten conversion, extension, and journal-data completion remain on their
synchronous owners. Scalar, vectored, fixed-buffer, and fixed-vector io_uring
operands all use the same filesystem alignment contract. The shared VFS
completion owner now runs queued-write notification and `O_SYNC`/`O_DSYNC`
durability after device success, with sync errors carried into the CQE. E4-10
The scalar io_uring read/write dispatch now carries `sqe.rw_flags` through the
same shared RWF admission and VFS owners as vectored I/O, including cursor
NOWAIT reads and per-operation append/sync behavior. E4-10
stays IN-PROGRESS pending final boot closure; inline-data and legacy-indirect mutation are covered, while journal-data remains on its synchronous owner. DAX provider completion is implemented and real-image evidence now covers x86_64 SMP=1. Focused io_uring
timestamp/RWF-sync image coverage passes on both architectures. The per-operation sync mode now travels with
the owned DIO transfer through the filesystem and block completion owners;
`dio_polled_image` pins deferred success/error, hole allocation, unwritten
conversion, and that transport, while `frame_coherency_image` proves mapped-page
invalidation.
| E4-16 | DONE | Historical ext4 rows are explicitly historical, mapped to the E4 inventory, and no longer carry stale pending SHAs or old current-suite counts. | baseline only | corrected rows map to an E4 item or retain explicit evidence |
| E4-17 | DONE | The multiblock allocator now keeps the canonical bitmap, free-order, fragment-order, locality-PA, inode-PA, stream-goal, and bounded candidate owners. Locality PAs retain a Linux-shaped busy/reserved prefix through durable claim, partial consumption, rebucketing, and abort; the on-disk bitmap remains authoritative and no parallel allocator state was introduced. | E4-07 | 401 unit tests, complete ext4 image matrix, fragmentation/ENOSPC and e2fsck coverage, both-architecture checks, and both-arch smoke |

## 3 — supported mode contract

The target is every useful ext4 mode that this kernel can support honestly. A mode is not “supported” because mount-option admission accepts its name.

| Mode family | Target disposition |
|---|---|
| `data=journal`, `data=ordered`, `data=writeback` | fully live, with Linux ordering and recovery rules |
| journal barriers and `nobarrier` | fully live through the block durability owner |
| journal checksums and `journal_async_commit` | live JBD2 feature transitions, ordering, and replay |
| delayed allocation and immediate allocation | live allocation/writeback policy |
| multiblock allocation, locality PAs, stream goals, stripe alignment | Linux-shaped lifecycle and heuristics |
| inode-table readahead | asynchronous cache-backed behavior |
| discard | capability-gated post-free discard |
| ACLs, user xattrs, quotas, project quotas | live policy and persistence |
| journal recovery, `noload`, `norecovery`, error policies | Linux ordering and error result |
| direct I/O options | implement when the direct-I/O owner is present; otherwise refuse rather than silently ignore |
| Inline data (regular files, directories, symlinks) | live through the shared inline-data owner, including multi-block regular-file conversion |
| DAX | live owner exists; x86_64 SMP=1 virtio-pmem image mounts, writes, and flushes pass; final SMP=2/AArch64 runtime evidence remains |
| encryption, bigalloc, verity, and other absent device/layout owners | explicit refusal is correct until the required owner exists |
| obsolete compatibility spellings | preserve Linux-compatible no-op behavior only where that is the reference behavior; document each one |

## 4 — dependency-ordered execution

### 4.1 E4-00: freeze the baseline and fixture ownership

1. Record the current ext4 package/image test counts, both architecture checks, dual smoke, and controlled GNOME/perf measurements.
2. Give every image test an isolated copy or an exclusive generated fixture; remove shared mutable image paths.
3. Add a failure-injection matrix for metadata reads, data reads, owned completions, extent reads, allocation, journal writes, flushes, and remounts.
4. Close or update stale ledger evidence only after the current commands reproduce it.

Evidence: `TMPDIR=/home/nd/oxide/ext4-test-tmp cargo test -p ext4 --all-targets
--no-fail-fast -- --test-threads=4` passed 375 unit tests plus the image suite;
`tools/test-build-check.sh` passed all 177 workspace test-target builds in
isolation; the complete ignored real-root workload passed serially on both
GNOME images. The former 62-failure result is historical only.

Exit: COMPLETE. The controlled baseline is committed, every mutable fixture
has one owner, E4-13 and E4-16 are resolved, and later measurements identify
the commit, image, architecture, SMP setting, and harness mode.

### 4.2 E4-02: establish the ext4 I/O and cache ownership model

1. Read the complete reference read, buffer-cache, page-cache, and completion paths.
2. Make one owner responsible for an outstanding request, its buffer, completion, error, and cache publication.
3. Define the mount lifetime needed by deferred work; cancellation/drop must prevent callbacks from touching a dead mount.
4. Preserve journal shadow precedence over clean metadata cache bytes.
5. Add tests for completion-before-wait, completion-after-wait, error completion, short completion, duplicate completion, invalid frame, and unmount cancellation.

Exit: E4-02 passes independently on x86_64 and aarch64 hosted/build paths, with no second cache or side-channel source of truth.

### 4.3 E4-01: repair and adopt owned concurrent block reads

1. Implement the reference-shaped owned-request path at the block boundary.
2. Convert ext4 reads only after E4-02 proves buffer and mount ownership.
3. Test out-of-order completions, queue depth, partial-range reads, metadata reads, extent-node reads, and concurrent callers.
4. Re-run boot images after every ownership change; do not mask failures with retries, timeouts, or disabled concurrency.

Exit: ext4 no longer depends on the serialized compatibility path for ordinary reads, all bytes match the device image, and both architectures reach the normal smoke milestone.

### 4.4 E4-03 and E4-04: close the ext4 read/write correctness failures

1. Instrument one provenance boundary at a time: inode read, extent resolution, device completion, frame allocation, frame publication, and page fill.
2. Reproduce the dconf read failure and classify the first failing owner.
3. Reproduce `/home` dconf write EIO with a small focused image, then follow allocation → extent update → data writeback → journal checkpoint.
4. Fix the owner named by evidence; preserve normal error returns and rollback semantics.
5. Verify remount, crash/replay, and live GNOME behavior on both architectures.

Exit: no unexplained EIO/SIGBUS remains in the controlled matrix; E4-14 is either fixed through the same owner or closed with controlled evidence.

### 4.5 E4-05 and E4-06: finish JBD2 transaction ownership and modes

1. Read the complete reference transaction, commit-record, barrier, checkpoint, and recovery ordering.
2. Replace the one-entry pending handoff with a retained checkpoint list and exact journal-space accounting.
3. Keep data ordering, journal ordering, target writeback, and clean-superblock publication in separate owned phases.
4. Add `journal_async_commit` as a real policy: validate incompatible data modes, set/read the on-disk feature, submit the commit record with the correct durability contract, and wait at the checkpoint boundary.
5. Add crash points before/after descriptor, data, commit, journal-superblock, home-write, and clean-publication operations. The harness now covers torn commit-record publication as well as partial descriptor/data bodies; broader crash/replay and write-amplification evidence remains.

Exit: all three data modes, barriers, checksums, recovery, and async commit have positive and negative tests; no mode is admitted while its ordering owner is absent.

### 4.6 E4-07: finish mballoc from the reference model

1. Compare every allocation-context field and state transition with the reference.
2. Complete group scan criteria and best-group selection after the order indexes are consulted. The bounded Linux best-available goal trim and bounded extent scoring are wired.
3. Complete locality PA candidate distance selection, use, trim, discard, and release lifecycle.
4. Validate stream/locality goals under fragmentation, CPU migration, ENOSPC, rollback, truncate, unlink, and remount.
5. Keep bitmap, buddy summaries, PA reservations, quota, journal, and on-disk counters under their canonical owners.

Exit: allocator model tests, fragmented image tests, failure injection, and e2fsck validation pass on both architectures; measured allocation work improves without changing placement correctness.

### 4.7 E4-09, E4-10, E4-11, E4-12: complete useful mount modes

1. Add each option to the one `Ext4Behaviour` owner only once.
2. Wire inode-table readahead through the lifetime-safe asynchronous I/O/cache owner from E4-02/E4-01.
3. Implement direct-I/O policy only through a real direct-I/O owner; refuse unsupported combinations with the reference errno.
4. Wire mbcache and bitmap-prefetch policy into the actual allocator cache lifecycle.
5. Audit every remaining admitted spelling and record implemented/refused/intentional-no-op disposition.
6. Test mount, remount, sysfs exposure, recovery, and option-order behavior.

Exit: no useful mode is accept-and-drop; no absent owner is represented as supported.

### 4.8 E4-08 and E4-15: optimize and prove the result

1. Re-run the syscall/function-time harness only after correctness work is green.
2. Attribute `newfstatat`, metadata reads, journal commits, allocations, and page fills to named phases.
3. Complete the transaction ownership dependency chain:
   - [DONE] add per-metadata-block ownership for read-modify-write and shadow publication;
   - [DONE] add per-operation running-transaction handles and rollback frames keyed by the handle;
   - [DONE] protect allocation-group bitmap/GDT decisions with group ownership while unrelated handles run;
   - make handle stop release credits without holding the parent inode lock across unrelated journal work;
   - retain checkpoint ordering, ordered-data rules, replay visibility, and failure rollback.
4. Fix htree downstream cost at its actual owner; do not optimize the already-fast index selection based on the aggregate ratio.
5. Compare against the frozen local-Linux baseline with the same userspace, image, SMP, workload, and measurement window.
6. Record distributions and regressions, not a single favorable run.

Current E4-08 transaction status: per-metadata-block writer ownership, per-handle
rollback frames, allocation-group ownership, and gate release during unrelated
handle bodies are implemented. Locality preallocation selection and retirement
are one atomic ownership transition, preventing concurrent handles from claiming
the same reserved block. The ext4 suite is 378/378; the allocator/e2fsck harness
is 7/7; hosted/test-build/feature checks pass on x86_64 and AArch64. The valid
real-root harness passes on current main. The whole-boot aggregate remains
uncredited because a fresh perf boot failed before the GNOME marker with
userspace resource/EIO failures and therefore is not comparable. A single-extent-cursor planner
experiment (PR #6496) passed hosted/image fixtures but produced early GNOME
boot EIOs and orphan/bitmap damage on a freshly repaired disposable image; it
was reverted in PR #6497. The planner remains unchanged until a harness covers
that real-root allocation shape.

The canonical VFS create paths now carry the already-resolved parent inode image
through regular-file create, mkdir, symlink, and mknod. This is a correctness and
ownership change shaped after Linux's in-core namespace operation; the existing
fallback remains for noncanonical/test callers. Focused create/ACL, real-root,
unit, and e2fsck harnesses are green; no aggregate speed gain is claimed.

The initial directory-block append now publishes the updated extent image into
the live newly-created directory inode. Hardlink and rename paths also publish
directory `i_size` after a possible append, so the VFS inode and ext4 image do
not diverge after namespace growth. The inode-reuse regression and complete
ext4 suite are green; this is a correctness closure, not a measured speed claim.

The mkdir path also publishes `i_nlink` to the live VFS parent and updates the
cached ext4 image from that same locked parent state. The serialized field and
the in-memory field now advance together as in Linux `ext4_mkdir`/`inc_nlink`.

The writeback path now waits for the per-page lock instead of converting
transient page-lock contention into `EIO`, matching Linux page writeback;
invalid frames and real device-write failures remain errors. Both the current
GNOME control and the immediate pre-B2925 control reproduced the old userspace
EIO before this fix. The post-fix harness reaches GNOME Shell at 33.57s with
that early EIO cascade gone. A later colord database disk-I/O error remains a
separate owner to investigate; it is not attributed to this page-lock change.

Indexed-directory lookup now visits selected htree leaves directly rather than
allocating a heap vector per lookup. This matches Linux's bounded `dx_frame`
traversal while preserving collision continuation and corruption fallback. The
full ext4 suite, directory image tests, and htree/e2fsck image matrix pass; the
standard GNOME image has no indexed directories, so no whole-boot gain is
claimed from this lane.

Fast symlink follows are now eligible for the Linux `i_link` inline cache, but
only after `fast_symlink_target()` excludes `EXT4_INLINE_DATA_FL`, as Linux's
`ext4_inode_is_fast_symlink()` does. The prior unguarded cache attempt caused
early GNOME I/O failures and was removed; this guarded version requires a fresh
harness boot before any performance claim.

Exit: each claimed gain has a reproducible before/after measurement; no correctness regression is traded for speed.

### 4.9 E4-17: finish the remaining mballoc lifecycle

The current allocator has the right ownership boundary and several Linux
selection summaries. B3004 adds a bounded indexed candidate pass before the
bitmap fallback; B3005 preserves physical-goal-first ordering; B3006 makes
locality-PA reclaim follow filesystem group order; B3007 filters PA masking to
the target group; B3010 makes inode-PA reclaim follow the same group order.
The Linux request normalization and partial-PA state-transition gap is closed.
Locality PAs retain their canonical object while a request is in flight, expose
only their unreserved suffix to competing requests, decrement busy ownership
after a successful claim, and release ownership without consuming blocks on
abort. The on-disk bitmap remains the authority; summaries are rebuilt or
invalidated at every transaction boundary and never become a second allocation
truth. B3014 adds the state-machine and full image evidence.

Exit: focused allocator state-machine tests, fragmentation/ENOSPC and
e2fsck-clean image coverage, both architecture checks, and both-arch smoke.

### 4.10 preserved performance history

The rows below are intentionally kept as a comparison series. They are not
interchangeable workloads: each is a real GNOME boot with `SMP=1`, and normal
desktop and socket variance is expected.

| revision | syscalls | CPU ms | average ns | `newfstatat` | block reads / ms | block writes / ms | result |
|---|---:|---:|---:|---:|---:|---:|---|
| `5d15845be` | 1,367,309 | 6,938 | 5,074 | 20,150 | 526 / 368 | 8,027 / 2,807 | GNOME Shell marker reached |
| `baf0ad839` | 1,367,913 | 7,043 | 5,148 | 20,921 | 526 / 333 | 8,300 / 2,878 | GNOME Shell marker reached |

The second row includes the merged inode-image and inode-cache lookup changes.
It does not demonstrate a whole-boot gain: the aggregate and `newfstatat`
values are within the harness's documented run-to-run variance. The lookup
phase remains the next measurement target.

B2994 (`c342e465d`): linear directory lookup now consumes the current block
through the canonical metadata owner before queuing the next bounded readahead
window. The previous ordering resolved the current block once for asynchronous
prefetch and again for the synchronous read, duplicating the extent walk on
each probe. This follows Linux `__ext4_find_entry`'s batch-read-then-consume
shape. Focused mount-image coverage, the full ext4 matrix, and both architecture
checks pass. The GNOME-marker harness did not reach a valid desktop sample, so
no aggregate speed gain is claimed yet.

B2995 runtime/perf evidence: the merged tree passes GNOME userspace probes on
both x86_64 and AArch64 SMP=1. One standard instrumented x86_64 run reached
the GNOME marker at 32 seconds and measured 1,368,741 syscalls, 5,706 ms CPU,
4,169 ns average, and `newfstatat` at 12,255 ns (16x host). Its repeat hit the
known dbus/GDM resources/EIO failure before the marker, so it is retained as
non-comparable; no whole-boot gain is claimed until successful repeats are
available.

B2997 status: slow symlink bodies now use one per-inode cache, matching Linux's
`page_get_link` page-cache ownership. Fast symlinks remain owned by the VFS
`i_link` cache, and immutable on-disk symlink contents are the only source
value. Two valid GNOME/SMP=1 runs reduced the symlink phase from the prior
~2.1 seconds to 322 ms and 271 ms. The aggregate syscall workload remains
within variance, so this is recorded as a phase win only. Blocking lookup and
inode-mutation attribution remain open under E4-08.

B2998 runtime evidence: the merged `main` tree reached GNOME Shell in a fresh
`make perf-report SMP=1` run at 32 seconds. It measured 1,369,358 syscalls,
5,633 ms CPU, and 4,114 ns average; the cumulative symlink phase was 380 ms.
This is a third valid post-cache sample, but the aggregate remains within
harness variance, so E4-08 and E4-10 are not closed by this measurement.

Current controlled perf sample (2026-08-30): `make perf-report SMP=1` reached
GNOME Shell in 36 seconds and measured 1,368,471 syscalls, 6,386 ms CPU, and
4,667 ns average. The largest compared ratios were `recvfrom` 20x,
`newfstatat` 16x, `munmap` 16x, `recvmsg` 13x, and absent-page write faults
13x. Ext4/VFS phase attribution names the remaining filesystem-side owner:
contended parent `i_rwsem` acquisition averaged 293 us on slow lookups,
exclusive inode hold averaged 698 us, ext4 linear lookup averaged 124 us, and
the backend lookup averaged 67 us. This is the input for the next
dependency-ordered mutation critical-section audit; it is not a whole-boot
gain claim.

## 5 — phase gate

Every execution item must pass:

- reference behavior read and mechanism recorded;
- focused hosted tests and relevant image tests;
- `git diff --check`;
- x86_64 kernel check;
- aarch64 kernel check;
- x86_64 smoke milestone;
- aarch64 smoke milestone;
- current `scratch/known_issues.md` evidence;
- clean merged `main` before the next dependency phase.

No ext4 item is complete while its dependency is only partially implemented, its mode is parser-only, or its performance claim lacks a controlled baseline.
