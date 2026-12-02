# ext4 program — unified repair plan

Reconciled 2026-11-30. This is the single current execution plan. The issue ledger owns defects; `scratch/C1583-ext4-cases.csv` owns case mappings; `scratch/C1583-ext4-compatibility.md` owns historical run evidence. Branch notes describe implementation only and must not become competing plans. The historical sections below are evidence, not the current queue or current completion claims.

## Current branch boundary

F1655 source `f0ca950c7` implements the missing Linux-shaped `FS_IOC_GETFSMAP` path without a
second geometry, allocation, or device owner: syscall owns ABI/usercopy and
LAST marking; the VFS open-operation table owns typed dispatch; ext4 reads its
existing superblock, GDT, allocation bitmap plus in-core reservation mask, and
`JournalBacking`. All seven fsmap matrix rows now have focused passing coverage.
The 1KiB, cross-group meta_bg/flex_bg, BIGALLOC, and external-journal fixtures
prove all seven data-device owner classes, cluster units, coalescing, sorted
device dispatch, count-only parity, bounded pagination, continuation, ordering,
and invalid-input errno. Both kernel targets compile. No boot, full-suite,
durability, or performance claim is made from this focused slice.

| Owner | Repaired path | Focused evidence |
|---|---|---|
| Topology and sysfs | One retained input installation per device. Driver-model lookup retains one match. Sysfs reads capabilities from its model owner. | Real VFS resolution and removal; same-minor replacement; IRQ injection while reading mutable input state. |
| Input event order | Each device serializes state, ordered packet delivery, native enqueue and output admission under IRQ-save. Producers and timers retain the installation. | Stale hardware report, stale queued output, rejected output state, nested IRQ mask restoration, synthetic release. |
| Virtio rings | Retire/recycle under transport exclusion; submit the copied batch after unlock. A concurrent drainer leaves pending work with the same queue. | Completion during delivery; replacement between two reports; corrupt completions. |
| Evdev | One published endpoint per minor. Readers retain that endpoint and their own unread buffer. One immutable membership snapshot serves a packet. | Concurrent client close/open, grab at last close, filter/overflow, disconnect/rebind. |
| Repeat and native delivery | Timer mutation saves IRQ state and expiry releases the queue before calling input. Native handlers enqueue to one ordered worker before returning to the producer. | Timer cancellation and release; keyboard and button release capacity under saturation. |
| Generic asynchronous poll | KI-1126 tracks per-request wake attribution and synchronous completion under a source subscriber lock. | Independent code finding outside the captured boot stack. |

Verified f3c82cdff input behavior on x86_64/KVM and aarch64/TCG with one vCPU and 4 GiB each. Both guests read event0's uevent, completed an input-subsystem change trigger and settle, reached active GDM, and delivered QEMU Right Ctrl press/release in order to two separately opened evdev readers. The x86 framebuffer rendered the GNOME desktop. ARM started Mutter/Wayland; its visible desktop was not confirmed. Both entered userspace shutdown when requested from the guest; the boot harness terminated QEMU before clean power-off. KI-0674/0675 retain the power-button investigation. Boot proof does not measure filesystem durability or syscall latency. Evidence: B3688-x86-physical-input.log, B3688-arm-boot.log and B3688-x86-display.png in the retained ext4-current evidence directory.

The keyboard regression uses the production evdev hook, two independent file descriptions and a counting native consumer. Reintroducing the former packet callback delivered two native presses where one was expected. The repaired path delivered one press and one release to each consumer.


## Completed work — retained evidence

Completed cohort details and intermediate controls moved to [closed cohort evidence](archive/ext4-completed-cohorts-2026-11-30.md). The live issue ledger is authoritative; historical candidate labels in that capture do not reopen fixed issues.

| Status | Branch | Completed owner / issue | Fixing source / evidence |
|---|---|---|---|
| IMPLEMENTED / INTEGRATION PASS | B3726-ext4-remount-lifecycle | VFS dirty-inode and final-unmount ownership; KI-1178 | Source `292921e55`. Private ext4 dirty registry, dirty self-pin and Drop finalizers removed. VFS `s_wb` owns dirty inode lifetime and mapping writeback; final active-super release owns sync, logical-count eviction and ext4 `put_super`. Linked ext4 inode eviction discards page cache; unlinked eviction additionally frees blocks/inode. 64 focused lifecycle/writeback/persistence checks and both kernel target checks pass; final ARM/x86 smoke reached responsive userspace on attempt1. Smoke does not qualify clean shutdown or retained media because the harness killed both guests after ignored ACPI power-button requests. No full-suite or performance claim. |
| FIXED / MERGED | B3707-ext4-external-journal | External-journal second-device lifecycle; KI-0094 slice | ecfe5bd30, PR7696, merged in 4533d4cf3. One canonical registry claim and one internal-or-external log map; external feature/checksum/UUID/geometry/user validation; journal I/O and barriers separated from filesystem home I/O; explicit override persisted after load. Focused external boundary 3/3, internal checkpoint 1/1, remount admission 1/1, red/green device-routing control, both kernel checks and both smoke arches pass. |
| FIXED / MERGED | B3708-ext4-fscrypt-options | Shared fscrypt owner before ext4 integration; KI-0094 slice | 12641dc0c, PR7697, merged in b20a56b93. Extracts the existing F2FS-private policy/context/key/name/content/inline machinery into `crates/kernel/fscrypt`; F2FS consumes that owner by re-export. Filesystem-specific inode/name/subblock capabilities and context-storage hooks stay in each filesystem. Existing vectors 121/121 and live encrypted-directory cases 10/10 pass; removing the re-export makes 40 production references fail to compile; both kernel targets and both smoke arches pass. |
| FIXED / MERGED | B3686-ext4-quota-prefix-cleanup | Prepared quota insertion, hidden activation and final-put oracle; KI1121/1122/1123 | 50ea53617. Touched qtree/free-entry fragments publish together; failed prefixes return owned capacity to current free list/qinfo. Hidden activation uses existing s_umount and filesystem activation lifetime; create/whiteout guards precede handles. Enabled bit last; visible flag snapshot captured before mutation; failed retained users keep closing/backend ownership. Eager full-record scan/seed API removed. Counted final-put oracle replaces stale second eviction, reproduced on unchanged main.151 distinct focused native passes; both kernel checks.17 prefix fault cuts plus cleanup double-failure include1KiB/4KiB neighbor variants, independent reopen/e2fsck. Old insertion, omitted create guard and early enabled controls RED; restored owners GREEN. No guest/full credit/latency claim. |
| FIXED / MERGED | B3685-ext4-credit-admission | Quota acquire and cache IO lifetime; KI1119/1120 | 2db7584f7. Logical-user pin under cache publication lock; allocation outside cache lock with enabled recheck; acquire owns record provisioning, dquot IO and shared quota-file IO serialize after journal admission. Canonical typed forget/revoke sets.129 distinct focused native passes and both kernel checks. Acquisition and pin controls RED then restored GREEN; real same/distinct-ID concurrency independently reopened. No guest or full credit-admission claim; insertion-prefix and activation races remain KI1121/1122. |
| FIXED / MERGED | B3684-ext4-journal-credit-admission | Journal publisher/data completion and sync lifetime; KI1114/1115/1116/1117/1118 | d2c67f327. Removes future dirty-store transaction registry/callback; completed physical data and polled conversion share precommit fence. Named sync preserves unrelated delalloc; no-new-transaction fsync fences physical overwrites. One sync_fs completion owner; writeback completion releases clean pin while retry/in-flight tags retain ownership. Canonical aborted-journal errno. Stale noload unit expectation corrected.108 distinct focused native passes; both kernel checks. Callback, submitted-data fence, DIO enrollment, fallback fence, duplicate barrier and pin-release controls RED then restored GREEN. No guest/runtime or latency parity claim; full credits subsequently landed in 757051311. |
| FIXED / MERGED | B3683-ext4-initialization-io-owner | Unwritten initialization versus logical zero; KI1112 | 332e322d8. Actual1200-block ENOSPC fallback changed from successful in-memory conversion followed by NoSpace publication to bounded physical initialization and durable reopen. Running/checkpoint aliases stay redo-owned; transient writer entries retire per cluster. Failed/partial initialization keeps old unwritten map; failed pre-commit flush emits no commit and closes writes.95 focused native passes, independent8MiB e2fsck and both kernel checks. Alias and stable-before-commit hook removals are RED; restored controls GREEN. No guest or Linux latency ratio claim. |
| FIXED / MERGED | B3682-ext4-journal-credit-admission | Canonical anonymous mount/File owner, atomic whole-tree graft and walked-root/path rendering; KI1062/1064/1066/1113 | b4086b6a5. Removes inode-private clone state and source-namespace pin; creator File owns dissolution, dup retains description, metadata observer and ordinary reopen inherit no dissolution. Graft reserves whole subtree before source changes, retains source/errno on failure and uses existing render helpers.91 distinct focused native passes plus both kernel checks; actual file-owner and whole-tree-charge controls RED then GREEN. Guest/syscall runtime remains unqualified. |
| MERGED / FOCUSED-PASS | B3682-ext4-journal-credit-admission | Journal membership and exact mounted footprint | b4086b6a5 removes mirrored active-handle count; sealing reads canonical handle map. Ordinary publication uses mounted-format exact footprint with checked width conversion;6 format units include actual emitted descriptor/revoke boundary counts. Full pre-mutation admission, reserves and restart remain OPEN1093; initialization prerequisite KI1112 is FIXED below. No new budget engine claimed. |
| FIXED / MERGED | B3681-ext4-journal-admission-owner | Mounted journal geometry/width/checksum/async; KI1111 | 063118cb1, PR7744.53 focused native passes and both kernel checks. Replay retains old format; remount/emitter share loaded format; RO orphan/configuration flush retry and first-revoke clean-tail controls pass. No guest/performance claim. |
| FIXED / MERGED | B3680-ext4-retry-allocation-contract | One regular append/write allocator, exact PA commit/abort and inode decoder; KI1108/1109/1110 | bb1819057, PR7743.51 focused passes, both kernel checks; repeated publication failures preserve physical retry identity. |
| FIXED / MERGED | B3679-ext4-journal-budget-owner | Path-local unwritten conversion and owned ENOSPC fallback; KI1107 | 598c57f54, PR7742.78 focused passes; identified PA baseline failure subsequently repaired by B3680. Both kernel checks. |
| FIXED / MERGED | B3678-vfs-mount-accounting-owner | One namespace accounting owner; KI1067 | fc6721077, PR7741.26 focused passes, both kernel checks. Clone/graft/root/lifetime repairs merged in B3682; remaining runtime qualification stays open. |
| FIXED / MERGED | B3677-ext4-quota-cleanup-evidence | First external-xattr feature publication and valid-media cleanup evidence; KI0997/1106 | f4fe344c5, PR7740.48 focused passes and both kernel checks. Historical epoll repair KI0983 separately reconciled, not a new source fix. |
| FIXED / MERGED | B3676-ext4-wide-count-finalization | Remaining wide-sector writer/finalization; KI1086 | 8c6d18483. Actual mutation, xattr/quota rollover and terminal encoding controls; synthetic wide states do not qualify multi-terabyte media. |
| FIXED / MERGED | B3675-ext4-bitmap-state-owner | Disk bitmap authority and consolidated allocator summaries | becb8759d; bounded allocator/cache controls.24 historical repairs reconciled separately against their original sources. |
| FIXED / MERGED | B3672-ext4-journal-layout-owner | Shared journal backing/geometry validation | Retained native journal/checkpoint/recovery controls; full credits subsequently landed in 757051311. |
| FIXED / MERGED | B3671-ext4-journal-credit-admission | Shared scoped handle identity/nesting | 47ad3753d.67 focused checks and both kernel checks; immediate registration negative control. No credit reservation claim. |
| FIXED / MERGED | B3670-ext4-truncate-lifecycle | Prepared truncate/setattr, cache EOF retirement; KI1098/1099 | 27bf9b6e3.29 focused passes, both kernel checks, growth and postpublication-preparation negative controls. |
| FIXED / MERGED | B3669-shared-metadata-rollback | Current metadata visibility, revoke/reuse, prepared publication, cache errors, ACL identity | PR7732. KI1087/1088→01ee7c70d;1089/1094→fe6b2b957;1090→43ae27eb9;1091→ec6f1c589;1095/1097→29d47b671. Broader qualification and KI1092 performance remain open. |

## Parent group inheritance

The group inheritance part of KI-0094 is complete in bc88012c9. A native idmapped creation case verifies the raw on-disk GID and the child directory's setgid bit. Linux 6.19.14, x86-64 Oxide and arm64 Oxide passed the same creation and remount probe on independent 16 MiB images. Each image passed read-only e2fsck and debugfs reported GID 313 for the renamed file created with the formatted default. The broader mount-option issue remains open.

## Extent-root reuse

KI-0974 is closed. On a 1 MiB image the native test converts a preallocation, verifies that the tree shrinks into the inode and that another file now owns the former leaf as written data. Reading through the saved obsolete root fails. A cold buffered read through the retained VFS inode returns the expected byte and independent e2fsck passes. The guest probe checks a retained descriptor, a shared mapping and a reopen against a 2 MiB payload. It passed on Linux 6.19.14 and both Oxide desktop guests with GNOME Shell live. Physical block reuse is asserted in the native fixture.

## Journal credit admission and restart

KI-1093 was fixed in 757051311. Focused validation across the repair includes 207 distinct ext4 tests and 13 scheduler workqueue tests. The native image oracles include remount, journal replay and independent e2fsck. These counts describe the repair cohort. The upstream test-suite coverage matrix is separate.

| Status | Branch | Operation | Implementation and evidence |
|---|---|---|---|
| FOCUSED PASS | B3687-ext4-credit-admission-owner | KI-1093 capacity and publication | The mounted journal format prices homes, descriptor blocks, revokes and the commit record. The handle map owns unspent grants and detached reservations. Running homes and revokes own consumption. Insufficient credit refuses the entire prepared metadata update before any byte changes. Pressure tests exercise checkpoint and retry. |
| FOCUSED PASS | B3687-ext4-credit-admission-owner | Buffered IO, mmap and direct IO | Writeback transfers a bounded dirty range after admission and mapping revalidation. Direct IO reserves conversion before dispatch. Completion consumes its reservation and releases mapping exclusion before immediate publication. Buffered-space and polled-IO image cases cover block sizes above and below page size, failed admissions, fsync and polling. |
| FOCUSED PASS | B3687-ext4-credit-admission-owner | Range changes and orphan recovery | Truncate and punch retire logical windows from the right. Insert extends EOF before shifting to the right. Collapse removes the gap, shifts left, then shrinks EOF. Reopen and independent filesystem checks cover published prefixes, quota accounting and orphan cleanup. |
| FOCUSED PASS | B3687-ext4-credit-admission-owner | Namespace, quota and inode-table initialization | Operation budgets cover directory growth, inode and block bitmaps, quota records, xattrs, and cleanup. The deep indexed-directory case forces a split below an interior parent. Inode allocation stays excluded while lazy initialization zeroes the table and fences the device. |

Range operations close direct-IO admission and wait for submitted completions before taking mapping exclusion. A producer that prices a write and encounters mapping contention releases its journal handle before waiting. DIO reserves one worker entry at submission. The last block callback publishes it to the existing scheduler handoff, including when ordinary worker slots are full. The worker converts unwritten extents, releases the inode DIO token and calls the VFS completion with its spinlocks released. Aggregate detached reservations leave room for a live operation. Journal publication and checkpointing never initiate dirty-file writeback.

The guest regression is `crates/kernel/ext4/tests/guest/polled_dio.py`. Run it inside the guest with `/var/tmp` on ext4. Both 4 GiB, single-vCPU release guests reached active GDM and passed the filesystem and IOPOLL controls on snapshot disks. The IOPOLL control preallocates a file, submits an aligned O_DIRECT write and read through an IOPOLL ring, checks both completion results, fsyncs and checks the data through a buffered reopen.

Static stack qualification remains open under KI-0019 and KI-1127. With the same 13,000-byte task-path threshold, main and the candidate report 237 and 156 over-budget x86-64 paths, and 156 and 70 arm64 paths. The estimated ext4 mount path fell from 20,296 to 18,744 bytes on x86-64 and from 20,080 to 18,512 on arm64. The checker now emits a separate fast-commit apply symbol on that path. The x86-64 xattr release estimate rose from 13,320 to 13,456 bytes. Its selected chain follows nested allocation admission into a checkpoint while the range handle is live. Nested admission returns at the existing handle before reaching checkpoint. These static estimates do not measure guest stack high-water marks.

## Ownership map and lock obligations

| Status | Branch | Invariant | Canonical owner / participating paths | Required reconciliation |
|---|---|---|---|---|
| AUDITED | B3669-shared-metadata-rollback | One device, one live filesystem | VFS device registry → superblock → RootfsState → Mount; mount aliases retain separate mount identities | Keep boot, ordinary mount, remount, lazy detach and last release on this owner; verify failure/concurrent reopen |
| GAP | B3669-shared-metadata-rollback | One inode incarnation and data cache | Counted InodeHold, VFS inode cache, frame_stores keyed by inode+generation, mapping frames | Audit raw helper entry points and resident flags/size/block projections; no new inode or data cache |
| MERGED / FOCUSED-PASS | B3669-shared-metadata-rollback | Current metadata through commit and checkpoint | Canonical MetadataEntry.current, running membership and immutable checkpoint versions | Parallel readable byte stores removed; named pressure/reuse/retry controls pass. Broader recovery coverage remains open |
| GAP | B3669-shared-metadata-rollback | Physical allocation and reuse | Disk bitmap authoritative; allocator summaries/PAs advisory; freeing transaction owns pending reuse exclusion | Forget/revoke merged; bounded credit and restart are covered by 757051311. No second allocation bitmap or broad rollback |
| GAP | B3669-shared-metadata-rollback | Namespace + inode + recovery consistency | Prepared directory edits/insertion, current inode fields, canonical orphan owner | Rename/link/unlink/rmdir now use shared publication; qualify remaining directory formats, fault cuts and lifecycle combinations |
| GAP | B3669-shared-metadata-rollback | Xattr values and quota charges | Inode writer → existing xattr mutex → leased advisory caches → current metadata/refcounts; canonical orphan final release | Provisional refs, old-ref retirement, parent publication, quota and cached values need one explicit lifetime contract |
| GAP | B3669-shared-metadata-rollback | Read/write/mmap/DIO coherence | Inode operation exclusion, DIO admission/count, mapping invalidation, page lock, dirty/writeback owners | Join range publication with checked cache/delalloc transitions and original error propagation |
| PARTIAL / QUALIFICATION OPEN | B3669-shared-metadata-rollback | Filesystem error and shutdown policy | Mount error record and existing journal-aborted gate; existing worker/lifecycle persistence | Four focused phase/error-owner controls pass; complete protected-region persistence, panic durability and lifecycle qualification remain open |

Lock graph is a set of operation-specific edges, not a newly invented global filesystem mutex:

- Syscall mount-write admission precedes inode writer exclusion. Namespace operations additionally obey parent/child/rename topology ordering. Generic xattr/ACL mutations must use the same inode writer; low-level hooks must not recursively acquire it.
- Range-changing regular-file operations exclude/drain DIO before mapping invalidation and extent mutation. Writeback uses mapping exclusion without inventing a competing inode lock; mmap/page-mkwrite and raw Mount callers require explicit entry contracts.
- Allocation uses existing group ownership, descriptor ownership and sorted metadata-buffer guards. Orphan publication uses existing orphan ownership and the same prepared-buffer owner. Document actual nested edges per caller, including callbacks and failure cleanup; do not infer safety from lock rank alone.
- Never wait for cache leases, outstanding I/O or journal restart while retaining a lock needed by their completion. Bounded restart must stop the current handle and release/revalidate relevant operation state before committing or reacquiring.
- Short MountState/index spinlocks protect state transitions only; blocking device I/O and teardown run outside them. Verify deferred release under real socket/IRQ/workqueue contexts as well as hosted execution.

## Current inventory reconciliation

The live routing below contains 16 items: one allocation-coverage item, eight
performance items held until step 10, one ext4 feature item, and six
cross-subsystem dependencies. It is reconciled against merged main
`38e2b6042`. KI-0005, KI-0017, KI-0022, KI-0023, KI-0024,
KI-0957, KI-1036, KI-1037 and KI-1096 are archived fixed and no longer appear
in the live routing. F1651 also retires KI-0368 after eleven unchanged focused
runs crossed the lazy inode-group boundary with 496 concurrent creates and
checker-clean media. No source patch is attributed without a historical
bisection. F1652 attributes KI-0998's PTE/mmap inversion repair to d4698b889
and revalidates both focused lock-order controls. F1653 attributes KI-1000 and
KI-1002's unified task-owned fault lifetime to d8d54f634 and revalidates the
cross-worker retirement and owner-pin controls. B3692 attributes KI-1005's
recoverable page-table installation and failed-root lifetime to d8d54f634 and
revalidates allocation, fault rollback and failed-fork cleanup. Broad guest,
durability and format qualification remain separate exit gates. B3693
attributes KI-1010's per-CPU ARM clockevent admission and idle wake closure to
d8d54f634; both focused controls and the retained current SMP2 graphical boot
pass. B3694 found that critical KI-0975 had been omitted from the prior live
routing count; its Linux-matched constant-stack htree sort is fixed by
7d9065450 and now passes the focused image cases plus a 5,000-entry SMP2 guest
split/enumeration/checker probe. Because the omitted row is archived in the
same reconciliation, the corrected live routing remains 20. B3695 attributes
KI-0313's split file-size publication to `7043f88ef` and the KI-0315/KI-0316
error-returning fill chain to `aa3b6eade`'s canonical completion wait and
submission-driven virtio queue restart; focused size/fill and nine deferred
dispatch controls pass. KI-0314 was an already-superseded intermediate
diagnosis that `3002e40a0` disproved but the ledger had failed to archive.
Removing the two routed page-fill rows leaves 18 live routed items; archiving
omitted KI-0314 and KI-0316 does not change that routing delta.
B3696 attributes KI-0379's callback-under-registry-lock repair to
`1ad581db5`; both direct reacquisition controls and all six initialized
SELinux label integration cases pass. Removing that routed VFS defect leaves
17 live items.
B3698 attributes KI-0484's case-insensitive personality fallback to
`24441c993` while retaining ext4's separate on-disk casefold semantics. The
real mixed-case DOS-drive walk and indexed ext4 Unicode casefold/checker cases
pass. Removing the last routed namespace defect leaves 16 live items.

| Status | Branch | Reconciled original mechanism | Fixing source / retained evidence |
|---|---|---|---|
| FIXED / MERGED | B3675-ext4-bitmap-state-owner | KI0976/0977 polled EOF and DIO exclusion | d4698b889; dio_polled_image EOF, sparse boundary, punch/mode-change in-flight write drainage. Exhaustive admission races and guest coverage remain qualification. |
| FIXED / MERGED | B3675-ext4-bitmap-state-owner | KI0978/0979 committed revoke prefix and recovery read errors | d4698b889; revoke commit/uncommitted alternatives, all-three-pass read faults, dirty-log retention image. |
| FIXED / MERGED | B3675-ext4-bitmap-state-owner | KI0980 home-write barrier before clean marker | d4698b889; journal_image recovery flush-failure retains log and later retry succeeds. Volatile-cache reorder oracle remains broader qualification. |
| FIXED / MERGED | B3675-ext4-bitmap-state-owner | KI0982/0985 dirty truncate prefix and KEEP_SIZE live EOF | d4698b889, strengthened27bf9b6e3; zero_range_image dirty-prefix/preallocation and cache_truncate_publication_image lifecycle controls. |
| FIXED / MERGED | B3675-ext4-bitmap-state-owner | KI0986 feature-specific journal admission/recovery | 4628f94dd; feature/geometry checks, incomplete-tail/read-failure controls and every recovery-write-cut image. Exhaustive feature/media combinations remain qualification. |
| FIXED / MERGED | B3675-ext4-bitmap-state-owner | KI1081/1085 pending frees/discard and retained PA admission | 0b9d7e648; pending_frees_image durability/refusal plus PA pressure/lease identity/mask and allocation-publication controls. Credit pressure controls are recorded under KI-1093. |
| FIXED / MERGED | B3675-ext4-bitmap-state-owner | KI1082/1083/1084 EA cleanup, create charge and xattr serialization | fe6b2b957 completes0b9d7e648; xattr_publication_image failure/reopen/concurrency and quota_create_rollback_image owned-charge cleanup. |
| FIXED / FOCUSED-PASS | B3676-ext4-wide-count-finalization | KI1086 wide sector writers | bb2256c62/fe6b2b957 established codec/live migration; source8c6d18483 completes terminal zero encoding and actual mutation/xattr/quota rollover controls. Synthetic encoded states are not multi-terabyte media qualification. |
| FIXED / RUNTIME-PASS | B3694-ext4-dir-sort-stack | KI0975 recursive directory-split sort exhausted the task stack | 7d9065450 replaces the generic recursive sort with ext4's constant-stack comb-sort/bubble-finish contract. Three disk-backed htree cases pass. An x86 SMP2 GNOME guest created, synced and enumerated 5,000 entries; clean shutdown and independent e2fsck passed with no fault/watchdog marker. |


| FIXED / MERGED | B3677-ext4-quota-cleanup-evidence | KI0983 epoll/input callback inversion | Original source d4698b889 releases epitem/interest locks before device poll and deadline callbacks. Fresh callback recursion regression:1PASS, all three sweeps; B3677-epoll-reconciliation.log. Historical repair, not a new source fix or fresh guest-hang qualification. |

## Dependency-ordered execution and exit gates

| Status | Branch | Order / existing E4 scope | Required deliverable | Gate before dependent work |
|---|---|---|---|---|
| PLAN | B3669-shared-metadata-rollback | 1. Ownership/locks — E4-02/03/10 | Caller→state→lock→publication→final release map for normal, background, mmap/DIO, raw/internal and failure paths; retain useful existing owners and name removed state | Review all changed contracts against affected subsystems; explicit lock edges and callback progress, no duplicate authority |
| PLAN | B3669-shared-metadata-rollback | 2. Metadata/journal lifetime — E4-02/05/06 | Canonical current buffer visibility across running/committed/checkpoint states, prefetch/reclaim, forget/revoke and block reuse | Fault-sensitive eviction/prefetch + metadata→data reuse + crash/replay controls and independent media reader |
| PLAN | B3669-shared-metadata-rollback | 3. Complete mutation migration — E4-03/07/11 | Link/unlink/rmdir/create/rename, inline/htree growth, extent/legacy ranges, xattr replacement all follow prepared publication and owned field updates | Named late-preparation faults, unaffected-neighbor preservation, concurrency, quota and remount agreement for EACH operation family |
| PLAN | B3669-shared-metadata-rollback | 4. Resource/accounting/error contract — E4-04/07/11/17 | Unpublished allocation/ref cleanup, 64-bit sectors, physical/inode quota release, PAs, pending-free pressure and bounded transaction credits/restart | Allocation+preparation+cleanup double-failure cases; retained orphan keeps charge; no unanchored resources committed; restart progress without held-owner deadlock |
| PLAN | B3669-shared-metadata-rollback | 5. Data/cache/kernel integration — E4-03/04/10 | Buffered write/read, shared mmap/mprotect, DIO sync/polled, zero/punch/truncate/shift, writeback/reclaim and swap exclusion share mapping/page lifetime | Actual VFS calls; dirty prefix/partial EOF, stale offsets, in-flight I/O, reservation failures and inode-read EIO; no swallowed failures |
| PLAN | B3669-shared-metadata-rollback | 6. Recovery/lifecycle — E4-04/05/06/11/14 | Mount/replay, orphan/quota activation, remount-ro, freeze/thaw, lazy detach, last unmount/shutdown, errors policy and durable clean state | Enumerated write/flush cuts; repeated recovery; no clean stamp after failed work; fresh and retained media checked independently |
| PLAN | B3669-shared-metadata-rollback | 7. Feature surface — E4-06/10/11/12 | Per-feature admission, actual consumers, media layouts, mutation/recovery, architecture prerequisites and missing owners listed below | Feature combinations tested on independently formatted media; refusal is honest admission, NOT completed compatibility |
| PLAN | B3669-shared-metadata-rollback | 8. Compatibility coverage — E4-00/13/16 | Classify every upstream registration/case by contract and applicability; independently authored native cases plus unmodified upstream comparison where runnable | Per-case Linux/x86/ARM result, exact revision/inputs/log, failure reason and owner; no mapping credit from a name match |
| PLAN | B3669-shared-metadata-rollback | 9. Integration — all dependent E4 items | One coherent candidate, both kernels, GNOME/Nautilus/root/home/Firefox workload, repeated sync/shutdown/remount | Final candidate native checks + both actual guests + independent root/home checks. Merge through canonical PR, fast-forward main, remove finished branch; no older worktree replay |
| PLAN | B3669-shared-metadata-rollback | 10. Performance — E4-08/09/15/17 | Full syscall/function attribution; descriptor-local access, canonical targeted writeback/reclaim, touched-path traversal, bounded copies and batching | Same inputs/CPU placement/permissions; call counts, exclusive time, copy bytes, waits, allocation/I/O/flush counts and probe overhead; repeated uninstrumented Linux/Oxide results |

Critical correctness defects and missing filesystem behavior take priority. Qualify compatibility and integrate correctness repairs before starting performance work. Independent read-only analysis may overlap; implementation has exclusive files/invariants and one integrator. Merged mechanisms retain their recorded focused evidence; remaining surface and qualification follow the current issue routing. No wholesale rewrite or new cache/registry is authorized by the existence of a defect.

## Complete live-work routing

All live filesystem-program IDs have exactly one primary group below. Branch
labels in this routing table are audit provenance; current execution ownership
is the branch boundary and guarded issue claims. These are work items, not a
claim that all historical defects remain reproducible. Kernel dependencies stay
with their canonical subsystem; filesystem symptoms do not establish ext4
causality.

| Status | Branch | Primary group | Ledger IDs | Route / remaining reconciliation |
|---|---|---|---|---|
| FIXED / INTEGRATION PASS | B3723-ext4-allocation-restart | Allocation, accounting and restart | KI-0007 | Source ef7f341d0 removes the data-only allocation policy and gives every caller the canonical short-result allocator contract. Failed publication uses one aborting unpublished-block rollback owner; implied BIGALLOC clusters remain owned by their existing mapping. Fragmented allocation, quota, cleanup-failure, BIGALLOC, extent, orphan and interrupted-truncate targets pass 75/75; independent e2fsck passes; both kernel feature builds pass. Final ARM and x86 smoke each reached responsive userspace on attempt 1. No boot-performance benefit is claimed. KI-0100's PA lifecycle and normalization is fixed in d7dbea05c; KI-0938's cluster geometry is fixed in 252eb47f2; KI-0961's delayed reservation owner is fixed in 4628f94dd; KI-0999's visible quota sync boundary is fixed in d4698b889. |
| OPEN | B3669-shared-metadata-rollback | Measured performance | KI-0033, KI-0035, KI-0039, KI-0303, KI-0993, KI-0994, KI-1068, KI-1092 | Step10 after correctness, compatibility and integration. Historical ratios are not current measurements. |
| INTEGRATION PASS | B3710-ext4-fscrypt-context | Feature and compatibility surfaces | KI-0094 | Steps7,8. VFS `s_master_keys` and canonical `i_crypt_info` are the only runtime owners; F2FS private key/cache/ioctl state is removed. Common fscrypt owns every policy/key ioctl, user claim, provisioning-key lookup, key removal, and inode-info lifetime; ext4/F2FS supply storage and device callbacks only. The mount map lock only publishes/removes master-key objects, each key has one sleepable state semaphore for secret/claims and one shared atomic presence field read by attached inode info, inode attachments have their own spinlock, and each identifier claim owns one internal `.fscrypt` key in the canonical generic-key store; EDQUOT publishes no master key and removal refunds the exact claim charge. Ext4 context parsing, create inheritance, atomic context/flag/ACL publication, encrypted namespace/symlink operations, and regular-file open policy are wired. Plaintext page-cache and mapper state reaches one physical-data submission owner: software crypto transforms its private request buffer, while `inlinecrypt` attaches the logical DUN to buffered reads/writes, zero writes, synchronous DIO and owned/polled DIO; request coalescing stops at physical/logical discontinuity and DUN wrap. Software-fscrypt DIO and encrypted extent shifts remain refused. `INCOMPAT_ENCRYPT` is admitted. External 16 MiB media covers add/set/get, encrypted directory/file/symlink, fsync, remount, re-add, data/name/link recovery, stable policy/nonce/salt, no plaintext marker, targeted key removal and independent e2fsck. Key removal syncs the filesystem and walks only the removed key's canonical inode list; directory children and inode aliases use VFS targeted pruning, clean last-put inodes take the filesystem fscrypt drop decision, and final eviction detaches the existing inode identity without a forbidden cache relookup. There is no filesystem-wide shrink or second cache. Focused controls: common ioctl 3/3, provisioning-key RED/GREEN 1/1, claim lifecycle 5/5, generic claim quota RED/GREEN 1/1, targeted owner selection RED/GREEN 1/1, external-media persistence/removal 2/2, VFS targeted prune 7/7, F2FS key-at-open 20/20, inline request-context RED/GREEN 1/1, encrypted direct media round-trip 1/1, direct cases 7/7, DIO planning 5/5 and extent/error/prealloc 35/35. Integration gates: hosted isolation 182/182, test-target isolation 182/182, both kernel checks, and final ARM/x86 smoke first-attempt PASS. Performance remains step10. |

## Feature and coverage matrix

### C1601 BIGALLOC migration boundary

KI-0938's cluster-granular allocator migration is fixed by 252eb47f2 on top of
the C1601 implementation cohort. The merged implementation has
one canonical `Superblock` geometry authority for the on-disk block size,
cluster size, cluster ratio and blocks/clusters per group. Parsing follows
Linux `ext4_handle_clustersize`: clusters cannot be smaller than blocks,
non-BIGALLOC geometry is 1:1, the bitmap is bounded by one filesystem block,
and blocks per group must equal clusters per group times the ratio.

BIGALLOC writable admission now requires extents and `first_data_block == 0`,
matching Linux's mount prerequisites. The cluster-indexed bitmap, descriptor
counts, block-valued superblock/statfs counts, allocation, partial-cluster
extent ownership, implied clusters, quota/`i_blocks`, replay, xattrs and extent
metadata all consume the canonical geometry. Block-bitmap checksums cover
`clusters_per_group`, not `blocks_per_group`.

Linux mballoc reserves the normalized grant in the in-core buddy/PA state, then
`ext4_mb_mark_diskspace_used()` journals only `ac_b_ex`, the clusters actually
returned to the inode. Oxide previously journaled the complete speculative PA
while keeping its only owner in RAM. A crash replay therefore leaked every
unconsumed PA block. C1601 now keeps the full normalized reservation only in
the canonical PA indexes and reservation mask; the disk bitmap and free counts
change when a cluster is consumed by an inode. Claim transfers that exact
cluster to the durable bitmap, while trim/discard only releases the in-core
reservation. There is no recovery-time leak scan or second allocation bitmap.
The ordinary allocator carries the logical cluster offset and converts durable
bitmap/counter changes in cluster units.
Extent hole allocation now also derives Linux's implied physical-cluster
mapping from a left or right neighbouring extent, bounded by the cluster edge
and the next mapped block. Because the bitmap already owns that cluster, this
path performs no second allocation or counter change.

Extent punch/truncate now has a distinct data-cluster retirement stage. It
releases a candidate physical cluster only when no retained mapping in the
inode still intersects that cluster, then clears one allocation-bitmap bit and
increments the group descriptor by one cluster while expanding the
superblock/pending-free accounting back to filesystem blocks. This preserves
Linux's partial-cluster rule without introducing a second ownership map.
Fast-commit and extent-bitmap replay use that same geometry: assignment rounds
out to every intersected cluster, reports the complete physical ownership to
recovery, and release clears only clusters wholly covered by its range. Group
descriptor deltas remain clusters while superblock deltas remain blocks.

BIGALLOC PA ownership keeps only complete unclaimed clusters in an
inode/locality PA. Selection reserves every cluster touched by a group request,
consumption durably claims and retires the complete cluster, and edge fragments
stay with the caller's implied-cluster mapping. A power cut after journal
publication replays the mapped cluster without replaying speculative PA tails.

Data extent insertion now carries the allocator's cluster charge and cleanup
ownership with the physical result. The first mapped block in a newly claimed
cluster charges the complete cluster to `i_blocks`/quota; later blocks and
implied mappings charge zero. Only the first fresh owner may free that cluster
on publication failure, so a failed later insertion cannot clear a bitmap bit
under an earlier mapping. Extent-tree metadata charging remains separate and
is now cluster-owned too: each node is allocated independently, as Linux does
through `ext4_new_meta_blocks`, and therefore cannot share a cluster with a
separately retired sibling. Insert, range-edit, rollback, contraction and replay
charge one cluster per metadata node while data-release accounting deduplicates
physical clusters. Journal homes and extent-node writes remain block-based;
BIGALLOC does not multiply those credits by the cluster ratio. Linux does not create
missing indirect mappings on BIGALLOC; Oxide now preserves readable/existing
legacy mappings but rejects a missing-branch allocation as corruption at the
same boundary. External xattr references charge one cluster, EA-inode values
round quota to cluster size, and replay reconstructs `i_blocks` from distinct
data clusters plus independently owned metadata-node clusters.

Independent 32 MiB media formatted by stock `mke2fs` with 4 KiB blocks,
16 KiB clusters, metadata checksums and a journal now proves partial-cluster
write/punch/release, external xattr allocation/removal, external extent-leaf
allocation/collapse, reopen and stock `e2fsck`. A separate power cut after
journal publication proves replay of the mapped cluster and absence of orphaned
PA tails. Focused evidence is 27/27 PA tests, 3/3 BIGALLOC image tests and 2/2
allocator-conformance tests. The latter exercises four groups at 1 KiB, 4 KiB
and 64 KiB block sizes with both one-block and eight-block allocation units,
exhaustion, wraparound, disjoint release, reopen and stock e2fsck. Hidden
project quota charges and releases exactly one physical cluster on independent
BIGALLOC media. Remaining qualification is broader feature combinations,
malformed/large geometries and both production guests; those are
qualification gaps, not alternate ownership implementations.

| Status | Branch | Surface | Present / gap / required proof |
|---|---|---|---|
| PARTIAL | B3669-shared-metadata-rollback | Geometry, checksums, 64-bit, flex/meta groups, sparse super, huge files | Admission/codec/validity owners exist; complete count writers, large geometry and malformed-media bounds need qualification |
| PARTIAL | B3669-shared-metadata-rollback | Direct/indirect/extents, inline files/dirs/symlinks, indexed/casefold dirs | Distinct valid disk formats must remain; share policy, publication and lifetime rather than force one format. Fault/restart coverage incomplete |
| PARTIAL | B3669-shared-metadata-rollback | Full journal modes, barriers, checksums, async commit, nojournal | Current-buffer/revoke/loaded-format owners merged; complete credits/restart, panic/error-region durability and full feature/media qualification remain |
| PARTIAL | B3669-shared-metadata-rollback | Fast-commit recovery/emission | Recovery scan/apply exists with partial case mappings; native fast-commit emission unmeasured. External-journal admission and ownership are implemented by B3707 with a canonical registry claim, validated journal superblock/UUID/geometry, and separated log/home devices. |
| PARTIAL | B3669-shared-metadata-rollback | Xattrs/EA inode, ACL, user/group/project quota, orphan chain/file | Readers and owners exist; operation-level publication/cleanup/accounting and cache coherence remain incomplete |
| PARTIAL | B3669-shared-metadata-rollback | DIO, polled I/O, DAX, swap, mmap/reclaim | Relevant owners exist. F1650 proves real x86 SMP2 virtio-pmem `dax=inode` and `dax=always`, plus current ARM SMP2 graphical/runtime and both target builds. Exact DAX fstests remain unrun; installed ARM QEMU lacks a virtio-pmem model. Other DIO/swap/mmap/reclaim qualification remains. |
| FOCUSED PASS / QUALIFICATION OPEN | F1623-ext4-bigalloc-case-parity | BIGALLOC | Writable admission, cluster allocator/accounting, PA claim lifecycle, partial clusters, xattrs, extent metadata, hidden project quota, journal replay and exact eight-block allocator geometries pass independent mke2fs/e2fsck media; broader combinations, large/malformed geometry and both guests remain |
| PARTIAL | B3710-ext4-fscrypt-context | Encryption, verity | Encryption is admitted through one common fscrypt owner with ext4/F2FS storage callbacks. Ext4 software and inline-crypto data submission share one plaintext-to-request owner across buffered and direct I/O. Identifier claims use the canonical generic-key quota and Linux-shaped map/per-key/inode locking. External-media persistence and targeted key-eviction qualification pass. Fs-verity, software-fscrypt DIO and encrypted extent shifts remain. Explicit refusals remain gaps, not compatibility credit. |
| FOCUSED PASS | B3729-ext4-mmp-owner | Multiple-mount protection | One per-superblock claim and updater own direct record I/O, admission, durable-state updates, takeover failure and revalidated clean release. Mount/remount failures stop the same owner; no timer-walk alias, registry, fallback or second lifecycle state exists. Five direct and one adapted registration mappings pass. |
| UNCLASSIFIED | B3669-shared-metadata-rollback | Resize, atomic writes, remaining ioctl/mount-option combinations | Inventory actual user entrypoints and feature/config-dependent Linux behavior; name backend and proof or retain missing status. Do not claim absent merely from a keyword scan |

Coverage inventory is historical, not a fresh test run:

| Status | Branch | Inventory | Qualified mapping/results | Outstanding |
|---|---|---|---|---|
| CURRENT INVENTORY | B3749-ext4-orphan-add-semantics | 350 ext4 KUnit registrations / 23 objects | 21 direct + 15 adapted + 18 partial | 296 unmapped; mapped is not a current full-parameter pass |
| HISTORICAL | B3669-shared-metadata-rollback | 71 ext4 fstests | 10 recorded paired passes | 61 unrun |
| HISTORICAL | B3669-shared-metadata-rollback | 809 generic fstests candidates | 20 recorded paired passes | 789 unrun/applicability unclassified |
| HISTORICAL | B3669-shared-metadata-rollback | 1,009 native entries in CSV | 1,000 recorded pass / 9 ignored at their recorded inputs | Not a fresh current-branch suite; do not aggregate old passes into branch qualification |
| OPEN | B3669-shared-metadata-rollback | Shared publication syscall probe | Linux host is Btrfs: explicit SKIP77 | Run same probe on actual Linux ext4 and both Oxide guests |

Test economy: first add one fault-sensitive reproduction for each missing contract, then run only the affected harness/cases during implementation. At integrated candidate only, run required cross-subsystem/architecture/media gates once; repeat for changed inputs or specific failures. Do not run the full suite for every edit. Performance target remains Linux parity, with no new ratio claim until measured.

## Latest recorded performance boundary

No matched timing run exists for current merged main8ac26c6f6. The latest B3657 survey predates this merge and contains 16 operation shapes. It records open+close1.92x, named stat1.41x, pread4KiB3.61x, pwrite4KiB3.17x, nullwritev6.70x, madvise3.90x, message pair3.33x and empty poll2.97x Linux time. Complete timings: scratch/B3657-syscall-survey.csv. No measured 1:1 claim. Descriptor-local reads prove bounded metadata work only.
