# ext4 program — unified repair plan

Reconciled 2026-11-30. This is the single current execution plan. The issue ledger owns defects; `scratch/C1583-ext4-cases.csv` owns case mappings; `scratch/C1583-ext4-compatibility.md` owns historical run evidence. Branch notes describe implementation only and must not become competing plans. The historical sections below are evidence, not the current queue or current completion claims.

## Current branch boundary

B3688 owns the input deadlock observed during early userspace boot. B3687 retains the unfinished ext4 journal-credit work. The live input stack identified a sysfs projection interrupted on the same CPU while holding the input registry; virtio softirq tried to acquire that registry from the interrupt tail. Both stacks and the matching ELF are recorded under KI-1124.

| Owner | Repaired path | Focused evidence |
|---|---|---|
| Topology and sysfs | One retained input installation per device. Driver-model lookup retains one match. Sysfs reads capabilities from its model owner. | Real VFS resolution and removal; same-minor replacement; IRQ injection while reading mutable input state. |
| Input event order | Each device serializes state, ordered packet delivery, native enqueue and output admission under IRQ-save. Producers and timers retain the installation. | Stale hardware report, stale queued output, rejected output state, nested IRQ mask restoration, synthetic release. |
| Virtio rings | Retire/recycle under transport exclusion; submit the copied batch after unlock. A concurrent drainer leaves pending work with the same queue. | Completion during delivery; replacement between two reports; corrupt completions. |
| Evdev | One published endpoint per minor. Readers retain that endpoint and their own unread buffer. One immutable membership snapshot serves a packet. | Concurrent client close/open, grab at last close, filter/overflow, disconnect/rebind. |
| Repeat and native delivery | Timer mutation saves IRQ state and expiry releases the queue before calling input. Native handlers enqueue to one ordered worker before returning to the producer. | Timer cancellation and release; keyboard and button release capacity under saturation. |
| Generic asynchronous poll | KI-1126 tracks per-request wake attribution and synchronous completion under a source subscriber lock. | Independent code finding outside the captured boot stack. |

Guest acceptance exercises the single-vCPU boot, input sysfs reads, trigger/settle and the GDM service on both architectures. The captured fault establishes the input defect; ext4 journal admission, desktop interaction, and syscall latency have separate acceptance criteria.

PR7748 merged quota acquire/cache/IO ownership into main fc56fa579. Finished B3685 local/remote refs deleted. Active checkout kernel-B3657 on B3686-ext4-quota-prefix-cleanup from exact main. KI1093/1121 transferred; full credits and insertion-prefix cleanup remain open. No new worktree or guest disk copy.

## Completed work — retained evidence

Completed cohort details and intermediate controls moved to [closed cohort evidence](archive/ext4-completed-cohorts-2026-11-30.md). The live issue ledger is authoritative; historical candidate labels in that capture do not reopen fixed issues.

| Status | Branch | Completed owner / issue | Fixing source / evidence |
|---|---|---|---|
| FIXED / FOCUSED-PASS | B3686-ext4-quota-prefix-cleanup | Prepared quota insertion, hidden activation and final-put oracle; KI1121/1122/1123 | 50ea53617. Touched qtree/free-entry fragments publish together; failed prefixes return owned capacity to current free list/qinfo. Hidden activation uses existing s_umount and filesystem activation lifetime; create/whiteout guards precede handles. Enabled bit last; visible flag snapshot captured before mutation; failed retained users keep closing/backend ownership. Eager full-record scan/seed API removed. Counted final-put oracle replaces stale second eviction, reproduced on unchanged main.151 distinct focused native passes; both kernel checks.17 prefix fault cuts plus cleanup double-failure include1KiB/4KiB neighbor variants, independent reopen/e2fsck. Old insertion, omitted create guard and early enabled controls RED; restored owners GREEN. No guest/full credit/latency claim. |
| FIXED / MERGED | B3685-ext4-credit-admission | Quota acquire and cache IO lifetime; KI1119/1120 | 2db7584f7. Logical-user pin under cache publication lock; allocation outside cache lock with enabled recheck; acquire owns record provisioning, dquot IO and shared quota-file IO serialize after journal admission. Canonical typed forget/revoke sets.129 distinct focused native passes and both kernel checks. Acquisition and pin controls RED then restored GREEN; real same/distinct-ID concurrency independently reopened. No guest or full credit-admission claim; insertion-prefix and activation races remain KI1121/1122. |
| FIXED / MERGED | B3684-ext4-journal-credit-admission | Journal publisher/data completion and sync lifetime; KI1114/1115/1116/1117/1118 | d2c67f327. Removes future dirty-store transaction registry/callback; completed physical data and polled conversion share precommit fence. Named sync preserves unrelated delalloc; no-new-transaction fsync fences physical overwrites. One sync_fs completion owner; writeback completion releases clean pin while retry/in-flight tags retain ownership. Canonical aborted-journal errno. Stale noload unit expectation corrected.108 distinct focused native passes; both kernel checks. Callback, submitted-data fence, DIO enrollment, fallback fence, duplicate barrier and pin-release controls RED then restored GREEN. No guest/runtime or latency parity claim; full credits remain KI1093. |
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
| FIXED / MERGED | B3672-ext4-journal-layout-owner | Shared journal backing/geometry validation | Retained native journal/checkpoint/recovery controls; full credits remain KI1093. |
| FIXED / MERGED | B3671-ext4-journal-credit-admission | Shared scoped handle identity/nesting | 47ad3753d.67 focused checks and both kernel checks; immediate registration negative control. No credit reservation claim. |
| FIXED / MERGED | B3670-ext4-truncate-lifecycle | Prepared truncate/setattr, cache EOF retirement; KI1098/1099 | 27bf9b6e3.29 focused passes, both kernel checks, growth and postpublication-preparation negative controls. |
| FIXED / MERGED | B3669-shared-metadata-rollback | Current metadata visibility, revoke/reuse, prepared publication, cache errors, ACL identity | PR7732. KI1087/1088→01ee7c70d;1089/1094→fe6b2b957;1090→43ae27eb9;1091→ec6f1c589;1095/1097→29d47b671. Broader qualification and KI1092 performance remain open. |

## Current journal credit admission

| Status | Branch | Item | Canonical owner / remaining contract |
|---|---|---|---|
| IN-PROGRESS | B3686-ext4-quota-prefix-cleanup | KI1093 admission and exact capacity | Mounted format is implemented; existing handles map must own unspent metadata/revoke budgets. Running buffer/forget membership owns consumption; journal_used/pending checkpoints own occupancy. Exact descriptor/data/revoke/commit footprint replaces fixed batch watermarks. |
| OPEN | B3686-ext4-quota-prefix-cleanup | Producer/completion lock ordering | Admit writeback before invalidation/dirty transfer; immediate write/mmap before page/mapping locks; DIO reserves conversion at submission; truncate/fallocate before DIO drain. Reserved async capacity differs from active handles; ordered commit cannot wait for itself. |
| OPEN | B3686-ext4-quota-prefix-cleanup | Atomic operations and coherent restart | Include quota qtree/index/allocator/ACL/orphan and failure cleanup costs before allocation. Nested operations retain one handle; extension nonblocking, restart stops/unlocks/revalidates at explicit cursor boundaries. No closure replay or unanchored inode/EA restart. |
| OPEN | B3686-ext4-quota-prefix-cleanup | Bounded producer migration before engine activation | Writeback claims one bounded dirty-mask window only after admission; current whole-dirty-set handle is unbounded despite128KiB IO clusters. DIO transfers unattached conversion reserve before dispatch. No refill from process completion under mapping lock/outstanding token. |
| OPEN | B3686-ext4-quota-prefix-cleanup | Restartable range mutation | Truncate/punch retire right-to-left with new EOF/orphan anchored first. Insert grows EOF then moves right-to-left; collapse punches once, moves left-to-right then shrinks EOF. Replace current whole-suffix shift edit with leaf/path publication and saved logical cursor; never replay high-level shift. |


Producer budget: reserve the union of inode-table and mapping paths, allocation/free bitmaps and GDT/superblocks, journalled payload+zeroout, quota index/record/free-list/qinfo and quota-file mapping/growth/undo; revokes cover all eligible retired/aborted physical blocks. Quota self-exemption terminates growth recursion. Reserve before dirty transfer/mapping/page/DIO locks, stop only at a completed mapping boundary, release and revalidate before the next admission.

KI1112 is repaired by332e322d8: unaliased initialization uses bounded physical I/O with transaction-owned pre-commit durability; running/checkpoint aliases retain canonical journalled zero replacement. Logical-zero writes retain the inode data mode, and original split failure semantics remain. Credit demand must include actual redo aliases and completion/cleanup costs; this is not a full admission engine or a claim that existing512/2048batch pressure is sufficient.

Final namespace publication bounds (unlink/rmdir4, hardlink4, existing-destination rename8, exchange8, absent-destination rename6; whiteout adds one inode) exclude growth, quota, retirement and cleanup. They are not complete admission budgets. Existing postmutation size refusal and512/2048batch thresholds remain until the complete producer contract is wired; no partial credit engine is claimed.

## Ownership map and lock obligations

| Status | Branch | Invariant | Canonical owner / participating paths | Required reconciliation |
|---|---|---|---|---|
| AUDITED | B3669-shared-metadata-rollback | One device, one live filesystem | VFS device registry → superblock → RootfsState → Mount; mount aliases retain separate mount identities | Keep boot, ordinary mount, remount, lazy detach and last release on this owner; verify failure/concurrent reopen |
| GAP | B3669-shared-metadata-rollback | One inode incarnation and data cache | Counted InodeHold, VFS inode cache, frame_stores keyed by inode+generation, mapping frames | Audit raw helper entry points and resident flags/size/block projections; no new inode or data cache |
| MERGED / FOCUSED-PASS | B3669-shared-metadata-rollback | Current metadata through commit and checkpoint | Canonical MetadataEntry.current, running membership and immutable checkpoint versions | Parallel readable byte stores removed; named pressure/reuse/retry controls pass. Broader recovery coverage remains open |
| GAP | B3669-shared-metadata-rollback | Physical allocation and reuse | Disk bitmap authoritative; allocator summaries/PAs advisory; freeing transaction owns pending reuse exclusion | Forget/revoke merged; bounded credit/restart remains KI1093. No second allocation bitmap or broad rollback |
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

Current live inventory is32:22 ext4-scope items (21 ext4-owner plus legacy branch-owned KI0974) and10 VFS-owner items (14 DEFECT,5 MISSING,8 PERF,5 COVERAGE). KI1114–1118 are FIXED by d2c67f327; KI1121/1122/1123 are FIXED by50ea53617 with focused native and both kernel checks; full credit admission KI1093 remains open. Twenty-four historical repairs are archived against their original fixing source. Conversion prerequisite KI1107, retry/claim/decoder KI1108/1109/1110 and mounted format authority KI1111 and anonymous mount ownership/graft/root/rendering KI1062/1064/1066/1113 are now closed; KI1112 initialization-zeroout progress is now repaired by332e322d8; previously omitted KI0974 remains routed for qualification of its earlier stale-root repair. These are open work items, not32 newly reproduced bugs; broad guest, durability and format qualification remain separate exit gates.

| Status | Branch | Reconciled original mechanism | Fixing source / retained evidence |
|---|---|---|---|
| FIXED / MERGED | B3675-ext4-bitmap-state-owner | KI0976/0977 polled EOF and DIO exclusion | d4698b889; dio_polled_image EOF, sparse boundary, punch/mode-change in-flight write drainage. Exhaustive admission races and guest coverage remain qualification. |
| FIXED / MERGED | B3675-ext4-bitmap-state-owner | KI0978/0979 committed revoke prefix and recovery read errors | d4698b889; revoke commit/uncommitted alternatives, all-three-pass read faults, dirty-log retention image. |
| FIXED / MERGED | B3675-ext4-bitmap-state-owner | KI0980 home-write barrier before clean marker | d4698b889; journal_image recovery flush-failure retains log and later retry succeeds. Volatile-cache reorder oracle remains broader qualification. |
| FIXED / MERGED | B3675-ext4-bitmap-state-owner | KI0982/0985 dirty truncate prefix and KEEP_SIZE live EOF | d4698b889, strengthened27bf9b6e3; zero_range_image dirty-prefix/preallocation and cache_truncate_publication_image lifecycle controls. |
| FIXED / MERGED | B3675-ext4-bitmap-state-owner | KI0986 feature-specific journal admission/recovery | 4628f94dd; feature/geometry checks, incomplete-tail/read-failure controls and every recovery-write-cut image. Exhaustive feature/media combinations remain qualification. |
| FIXED / MERGED | B3675-ext4-bitmap-state-owner | KI1081/1085 pending frees/discard and retained PA admission | 0b9d7e648; pending_frees_image durability/refusal plus PA pressure/lease identity/mask and allocation-publication controls. Full credit pressure remains KI1093. |
| FIXED / MERGED | B3675-ext4-bitmap-state-owner | KI1082/1083/1084 EA cleanup, create charge and xattr serialization | fe6b2b957 completes0b9d7e648; xattr_publication_image failure/reopen/concurrency and quota_create_rollback_image owned-charge cleanup. |
| FIXED / FOCUSED-PASS | B3676-ext4-wide-count-finalization | KI1086 wide sector writers | bb2256c62/fe6b2b957 established codec/live migration; source8c6d18483 completes terminal zero encoding and actual mutation/xattr/quota rollover controls. Synthetic encoded states are not multi-terabyte media qualification. |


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
| PLAN | B3669-shared-metadata-rollback | 8. Performance — E4-08/09/15/17 | Full syscall/function attribution; descriptor-local access, canonical targeted writeback/reclaim, touched-path traversal, bounded copies and batching | Same inputs/CPU placement/permissions; call counts, exclusive time, copy bytes, waits, allocation/I/O/flush counts and probe overhead; repeated uninstrumented Linux/Oxide results |
| PLAN | B3669-shared-metadata-rollback | 9. Compatibility coverage — E4-00/13/16 | Classify every upstream registration/case by contract and applicability; independently authored native cases plus unmodified upstream comparison where runnable | Per-case Linux/x86/ARM result, exact revision/inputs/log, failure reason and owner; no mapping credit from a name match |
| PLAN | B3669-shared-metadata-rollback | 10. Integration — all dependent E4 items | One coherent candidate, both kernels, GNOME/Nautilus/root/home/Firefox workload, repeated sync/shutdown/remount and matched timings | Final candidate native checks + both actual guests + independent root/home checks. Merge through canonical PR, fast-forward main, remove finished branch; no older worktree replay |

Order is dependency-driven. Independent read-only analysis may overlap; implementation has exclusive files/invariants and one integrator. Merged mechanisms retain their recorded focused evidence; remaining surface and qualification follow the current issue routing. No wholesale rewrite or new cache/registry is authorized by the existence of a defect.

## Complete live-work routing

All32 live program IDs (31 ext4/VFS-owner rows plus legacy branch-owned KI0974) have exactly one primary group below. Branch labels in this routing table are audit provenance; current execution ownership is the branch boundary and guarded issue claims. These are work items, not a claim that all historical defects remain reproducible. Kernel dependencies stay with their canonical subsystem; filesystem symptoms do not establish ext4 causality.

| Status | Branch | Primary group | Ledger IDs | Route / remaining reconciliation |
|---|---|---|---|---|
| RECONCILE | B3669-shared-metadata-rollback | Historical boot/damage symptoms | KI-0005, KI-0017, KI-0022, KI-0023, KI-0024, KI-0974 | KI0974 was omitted from this routing: original stale frame-store root removed in7d9065450, dedicated stale-root/reuse and fresh guest qualification remain. Keep original observations; correlate current root/home media and boot failures before assigning mechanism. Steps2,5,6,10. |
| OPEN | B3669-shared-metadata-rollback | Metadata, recovery and lifecycle | KI-1036, KI-1037 | Steps1,2,6. Existing code may already repair historical mechanisms; current faults/media establish closure. |
| OPEN | B3669-shared-metadata-rollback | Allocation, accounting and restart | KI-0007, KI-0100, KI-0938, KI-0961, KI-0999, KI-1093 | Steps2,3,4. Include zero-space, fragmentation, large counts, quota and partial cleanup. |
| OPEN | B3669-shared-metadata-rollback | Measured performance | KI-0033, KI-0035, KI-0039, KI-0303, KI-0993, KI-0994, KI-1068, KI-1092 | Step8 after relevant correctness dependencies. Historical ratios are not current measurements. |
| OPEN | B3669-shared-metadata-rollback | Feature and compatibility surfaces | KI-0094, KI-0111, KI-0957, KI-1096 | Steps7,9. Consumer/admission/runtime proof, including DAX and the incomplete ext4/039 run. |
| DEPENDENCY | B3669-shared-metadata-rollback | VFS and other kernel owners | KI-0003, KI-0066, KI-0946, KI-1029, KI-1033, KI-1076 | Steps1,5,6,10. Pathname races, overlay ACL rewrite, device identity, alias uniqueness, VMA vm_file ownership, failed-open versus fully-open release. Repair in canonical subsystem, not ext4. |

## Feature and coverage matrix

| Status | Branch | Surface | Present / gap / required proof |
|---|---|---|---|
| PARTIAL | B3669-shared-metadata-rollback | Geometry, checksums, 64-bit, flex/meta groups, sparse super, huge files | Admission/codec/validity owners exist; complete count writers, large geometry and malformed-media bounds need qualification |
| PARTIAL | B3669-shared-metadata-rollback | Direct/indirect/extents, inline files/dirs/symlinks, indexed/casefold dirs | Distinct valid disk formats must remain; share policy, publication and lifetime rather than force one format. Fault/restart coverage incomplete |
| PARTIAL | B3669-shared-metadata-rollback | Full journal modes, barriers, checksums, async commit, nojournal | Current-buffer/revoke/loaded-format owners merged; complete credits/restart, panic/error-region durability and full feature/media qualification remain |
| PARTIAL | B3669-shared-metadata-rollback | Fast-commit recovery/emission, external journal | Recovery scan/apply exists with partial case mappings; native fast-commit emission unmeasured. External-journal admission/owner must be fully classified, not inferred from recovery code |
| PARTIAL | B3669-shared-metadata-rollback | Xattrs/EA inode, ACL, user/group/project quota, orphan chain/file | Readers and owners exist; operation-level publication/cleanup/accounting and cache coherence remain incomplete |
| PARTIAL | B3669-shared-metadata-rollback | DIO, polled I/O, DAX, swap, mmap/reclaim | Relevant owners exist; host tests are not production DMA/IRQ/lifetime proof; DAX SMP=2 and ARM final runtime gaps remain |
| MISSING | B3669-shared-metadata-rollback | BIGALLOC, encryption, verity, MMP | Absent from supported writable feature surface; require cluster allocator / encryption / verified data / multiple-mount protection owners, respectively. Explicit refusal prevents false support but does not meet full compatibility |
| UNCLASSIFIED | B3669-shared-metadata-rollback | Resize, atomic writes, remaining ioctl/mount-option combinations | Inventory actual user entrypoints and feature/config-dependent Linux behavior; name backend and proof or retain missing status. Do not claim absent merely from a keyword scan |

Coverage inventory is historical, not a fresh test run:

| Status | Branch | Inventory | Qualified mapping/results | Outstanding |
|---|---|---|---|---|
| HISTORICAL | B3669-shared-metadata-rollback | 350 ext4 KUnit registrations / 23 objects | 14 direct + 11 adapted + 15 partial | 310 unmapped; mapped is not a current full-parameter pass |
| HISTORICAL | B3669-shared-metadata-rollback | 71 ext4 fstests | 10 recorded paired passes | 61 unrun |
| HISTORICAL | B3669-shared-metadata-rollback | 809 generic fstests candidates | 20 recorded paired passes | 789 unrun/applicability unclassified |
| HISTORICAL | B3669-shared-metadata-rollback | 1,009 native entries in CSV | 1,000 recorded pass / 9 ignored at their recorded inputs | Not a fresh current-branch suite; do not aggregate old passes into branch qualification |
| OPEN | B3669-shared-metadata-rollback | Shared publication syscall probe | Linux host is Btrfs: explicit SKIP77 | Run same probe on actual Linux ext4 and both Oxide guests |

Test economy: first add one fault-sensitive reproduction for each missing contract, then run only the affected harness/cases during implementation. At integrated candidate only, run required cross-subsystem/architecture/media gates once; repeat for changed inputs or specific failures. Do not run the full suite for every edit. Performance target remains Linux parity, with no new ratio claim until measured.

## Latest recorded performance boundary

No matched timing run exists for current merged main8ac26c6f6. The latest B3657 survey predates this merge and contains 16 operation shapes. It records open+close1.92x, named stat1.41x, pread4KiB3.61x, pwrite4KiB3.17x, nullwritev6.70x, madvise3.90x, message pair3.33x and empty poll2.97x Linux time. Complete timings: scratch/B3657-syscall-survey.csv. No measured 1:1 claim. Descriptor-local reads prove bounded metadata work only.
