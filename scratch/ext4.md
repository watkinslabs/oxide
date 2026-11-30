# ext4 program — unified repair plan

Reconciled 2026-11-30. This is the single current execution plan. The issue ledger owns defects; `scratch/C1583-ext4-cases.csv` owns case mappings; `scratch/C1583-ext4-compatibility.md` owns historical run evidence. Branch notes describe implementation only and must not become competing plans. The historical sections below are evidence, not the current queue or current completion claims.

## Current branch boundary

PR7743 merged unified append/allocation and exact PA completion into main77ea66ade. Finished B3680 local/remote refs deleted. Active checkout kernel-B3657 on B3681-ext4-journal-admission-owner from exact main. KI1093 transferred; retry baseline is repaired and complete credit admission remains open. No new worktree or guest disk copy.

## B3681 journal format ownership — validated source

| Status | Branch | Item | Evidence / remaining boundary |
|---|---|---|---|
| FIXED / AWAITING MERGE | B3681-ext4-journal-admission-owner | KI1111 mounted format authority | Source063118cb1; CLI moved the fixed issue to the archive.  One immutable mounted owner resolves physical geometry, record width, checksum and async features from validated first-mount inputs. Replay retains its old format; initial configuration precedes writable orphan recovery. Remount checksum requests are ignored; emission uses loaded features. No live-option format renegotiation or parallel journal cache. |
| FOCUSED-PASS | B3681-ext4-journal-admission-owner | Boundary controls | Five format units pass, including filesystem/journal width combinations, geometry drift, initial read-only orphan recovery and failed-flush durability retry. Prior remount and first-revoke/fast-tail negative controls fail with the respective owner hook/order removed. Final native53PASS: format units5, option admission units3, journal_image24, fsync16, remount1 and mode admission4. Both kernel target checks pass. The legacy-mode fixture now clears filesystem64; a separate case proves wide-filesystem/legacy-journal refusal without media mutation. Read-only source review found no blocker. Logs B3681-{final-format,final-options,final-native,final-admission,kernel-x86_64,kernel-aarch64}.log under /home/nd/ai/ext4-current. No full suite, guest or performance claim. |
| OPEN | B3681-ext4-journal-admission-owner | KI1093 credit admission | Format authority is a prerequisite, not pre-mutation admission. Existing handle budgets, exact emitter footprint and canonical log occupancy still require producer/completion integration, extension and coherent restart without closure replay. |

## B3680 one regular-file allocation and PA completion owner

| Status | Branch | Item | Evidence / remaining boundary |
|---|---|---|---|
| FIXED / MERGED | B3680-ext4-retry-allocation-contract | KI1108/1109 retry and exact PA ownership | Sourcebb1819057 diagnoses real failure rather than weakening the oracle: first block75, failed inode publication at reserved76, retry wrongly chose77. Mapped write now retires inode/locality advisory claims after successful mapping insertion; unpublished bitmap cleanup precedes reservation abort. Original contiguity assertion passes, strengthened for16 repeated failures at1-block/locality and17-block/inode-PA sizes, exact maps/free counts/EOF/data and independent reopen. |
| FIXED / MERGED | B3680-ext4-retry-allocation-contract | Remove append allocation divergence | Aligned regular append and ordinary write share write_inode_layout and existing reservation/mapping/error cleanup. Deletes append-only fresh/peek/goal/claim paths and allocator wrapper; directory/partial-block append keeps distinct metadata semantics. Stale group-claim reproduction RED on old alternate append, GREEN through shared mapped owner; no stranded busy slot remains. |
| FIXED / MERGED | B3680-ext4-retry-allocation-contract | Exact concurrent locality claims | Commit/abort use one existing-PA partition helper. Abort releases its own physical block, not a different outstanding busy-prefix claim. Other busy blocks keep precise ownership across6 abort orders and48 mixed commit/abort schedules; physical union excludes only consumed blocks. No parallel claim registry or new lock. |
| FIXED / MERGED | B3680-ext4-retry-allocation-contract | KI1110 canonical inode decode | Existing inode checksum/parse/identity owner extracted as decode_inode_slot. Append reuses its already-read canonical slot; ordinary inode read uses the same decoder. Corrupt covered-byte test requires append/write BadChecksum with unchanged slot/free count/mapping. No repeated slot read or alternate unchecked parser. |
| FOCUSED-PASS | B3680-ext4-retry-allocation-contract | Validation | Native51PASS: preallocation units15, extent integration25, checksum10, targeted journaled append1. Both kernel target checks pass; source review found no blocker. Inode-PA release fixtures now intentionally exceed the shared small-file locality window before asserting inode-local tails. Source unchanged from target checks. Logs B3680-{retry-diagnostic,claims-before,stale-before,final-units,final-native,slot-validation,journal-append,kernel-x86_64,kernel-aarch64}.log under /home/nd/ai/ext4-current. No full suite, fresh guest or latency/parity claim. |

## B3679 bounded conversion prerequisite

| Status | Branch | Item | Evidence / remaining boundary |
|---|---|---|---|
| FIXED / MERGED | B3679-ext4-journal-budget-owner | KI1107 local unwritten-state conversion | Source598c57f54 routes buffered conversion, completed DIO ranges and initialized/unwritten transitions through existing affected-path TreeEdit. Removes whole-map gathering/replacement and its separate fallback publisher; full reconstruction remains replay-only. Existing range publication owns fresh-node cleanup, current inode counts, quota and obsolete-node retirement. |
| FOCUSED-PASS | B3679-ext4-journal-budget-owner | Bounded touched-path evidence | Two-leaf100-extent fixture retains root/untouched leaf identities and bytes; ordinary conversion with leaf room dirties exactly converted leaf+inode and allocates no metadata, for buffered and completed-range paths. Old source fails retained-root control. Full target leaf with ENOSPC uses no-allocation zeroout, leaves unrelated branch untouched and dirties two metadata blocks. No elapsed-time or Linux ratio claim. |
| FOCUSED-PASS | B3679-ext4-journal-budget-owner | Quota and error ownership | Shared fallback planner validates leaves/ranges before data zeroing, prepares metadata then zeros hidden bytes before publishing flags. Original split error survives failed fallback; EIO never triggers fallback. Complete plan/publication attempt catches metadata-charge EDQUOT after successful physical split allocation and cleanup. New checker-valid8MiB quota test RED on candidate before that correction, GREEN with exact free/i_blocks/quota, independent reopen and e2fsck. Review found no remaining blocker. |
| FIXED / MERGED HISTORICAL | B3679-ext4-journal-budget-owner | KI0991/0996 reconciled | Originald4698b889 introduced EOF-qualified small zeroout and ENOSPC/EDQUOT allocation-free completion. Existing EOF writeback and both conversion-direction/failed-zeroout controls pass; current cohort preserves these mechanisms and strengthens real quota evidence.24 historical repairs now archived, not24 new fixes. |
| FOCUSED / BASELINE FAILURE | B3679-ext4-journal-budget-owner | Validation | Units28PASS; focused integration50PASS plus1FAIL (dio11, extent23PASS/1FAIL, mapping1, unwritten6, quota1, zero8). Total78PASS/1baselineFAIL. Both kernel target checks pass. KI1108 recorded exact retry-contiguity assertion failing unchanged on mainad57440b0; later sourcebb1819057 repairs the real claim defect without weakening that assertion. Logs B3679-{conversion-before,quota-before,quota-after,final-units,final-native,native-remaining,pa-main-baseline,kernel-x86_64,kernel-aarch64}.log under /home/nd/ai/ext4-current. No full suite, guest or performance qualification. |
| OPEN | B3679-ext4-journal-budget-owner | KI1093 full admission | Path-local conversion removes one unbounded prerequisite; no credit engine is claimed. Reuse existing exact emitter footprint and canonical handle map/log occupancy. Include quota/allocator costs; migrate admission before mapping/page/DIO locks and reserve completion capacity independently of active handles. Ordered writeback currently owns no credits and must not wait for its own commit. |

## B3678 canonical mount accounting

| Status | Branch | Item | Evidence / remaining boundary |
|---|---|---|---|
| FIXED / MERGED | B3678-vfs-mount-accounting-owner | KI1067 live/pending count transaction | Sourcefc6721077 replaces independent public atomics and duplicate numeric writers with one namespace-owned IRQ-safe arithmetic leaf. Typed reservations pin the namespace; commit transfers both fields under one lock, abort/detach conserve charges, checked subtraction rejects overflow. Initial anonymous root uses this owner without imposing graft admission. |
| FIXED / MERGED | B3678-vfs-mount-accounting-owner | Structural publication and teardown | Ordinary/bind/root, copied namespaces, both clone publishers and anonymous graft commit charges under MOUNT_WRITE. Successful unlink releases charge in the same writer region; namespace pins and detached resources survive until outside it. Leaf acquires no further lock, allocates nothing and calls no callback. Read-only review found no blocker. |
| FOCUSED-PASS | B3678-vfs-mount-accounting-owner | Native26 and both target checks | Conservation test fails on old code; eight workers mix reserve/commit/abort/detach and verify barrier-separated totals. Admission stress tracks occupied slots independently; wide internal counts reject overflow. Actual register/unregister race runs1000 cycles at cap2, leaves one root and zero pending. Existing mount cap/copy, owner-finalization and namespace constructors pass. Both kernel target checks pass; no full suite, fresh guest or speed claim. Logs B3678-{accounting-before,final-native,publication-race,kernel-x86_64,kernel-aarch64}.log under /home/nd/ai/ext4-current. |
| OPEN | B3678-vfs-mount-accounting-owner | Remaining scope | KI1062/1064/1066 clone ownership, partial publication and subtree roots, plus KI1076 failed-open finalization, remain separate real defects. Full pre-mutation journal credits/restart remain KI1093; accounting closure does not imply mount lifecycle or filesystem qualification. |

## B3677 durable quota cleanup and xattr feature advertisement

| Status | Branch | Contract | Evidence / limit |
|---|---|---|---|
| FIXED / MERGED | B3677-ext4-quota-cleanup-evidence | KI0997 durable external-xattr cleanup | Sourcef4fe344c5 migrates old hello.txt quota setup to checker-valid8MiB fixture. Normal free-preparation failure retains live/durable xattr+quota, successful retry releases exact block/sectors/quota. Unpublished cleanup failure proves injected fault, closed admission, failed sync, independent baseline recovery while failed mount remains alive, xattr/quota agreement, strict checker and successful recovered retry. Existing block cleanup owner reused; no handle undo reinstated. |
| FIXED / MERGED | B3677-ext4-quota-cleanup-evidence | KI1106 missing compatible feature | Successful first xattr lacked EXT_ATTR: independent checker rejected i_file_acl/i_blocks/quota; disposable flag-only diagnostic passed, original remained RED. Existing replacement publisher now composes first feature OR/checksum with parent/storage/orphan/free ranges using canonical current SB bytes. Shared immutable read, no full-block inspection copy, shadow flag or second writer. |
| FOCUSED-PASS | B3677-ext4-quota-cleanup-evidence | Feature publication boundaries | First ibody mutation and early/late preparation failures cover1KiB plain and4KiB metadata-csum filesystems; concurrent first attributes preserve both values, exact quotas/free counts and all other compatible bits. Independent reopen/checker pass. Public xattrs and inherited ACLs reach this owner; inline helpers preserve existing/internal layout. Narrow review found no blocking lock/ownership/range-index edge. |
| FOCUSED-PASS | B3677-ext4-quota-cleanup-evidence | Integrated checks | Native48PASS: ACLinherit4, blockcleanup13, xattrcleanup/feature5, externalxattr9, xattr6, publication11. Both kernel target checks pass. Shared recovery helper additionally returns owned recovered media/fs/sb for successful retry checks. No full suite, guest boot or performance claim; fixtures remain miniature/bounded8MiB with owned cleanup. |

## B3676 wide allocation counts and completion reconciliation

| Status | Branch | Contract | Evidence / limit |
|---|---|---|---|
| MERGED / FOCUSED-PASS | B3676-ext4-wide-count-finalization | KI1086 one allocation-count codec | Source8c6d18483 migrates final inode-slot release to existing codec, clearing low/high words and huge units together. Terminal control RED12884901888 sectors/GREEN0; both unit states and both images exercise final publication/reopen. Existing live mapping/xattr/quota codec migration is retained, not reimplemented. |
| FOCUSED-PASS | B3676-ext4-wide-count-finalization | Wide mutation / quota boundaries | Three native cases cover32-bit rollover,48-bit counts, huge units, nonminimal incoming units, append/punch, external-xattr attach/detach and independent reopen. Real hidden quota backend preserves exact allocation/xattr charge/release deltas across rollover and independent backend reopen. Encoded counters are synthetic; not valid multi-terabyte media qualification. |
| MERGED / FOCUSED-PASS | B3676-ext4-wide-count-finalization | KI1105 persisted orphan oracle | Existing fault test assumed slot0 of first orphan block. New oracle independently scans persisted slot bytes, requires a unique matching inode, then checks that same record survives failure and clears on retry. Actual chain/file linked/unlinked fault test passes; production slot choice unchanged. |
| FOCUSED-PASS | B3676-ext4-wide-count-finalization | Verification | Terminal1+wide native3+codec4+orphan13=21 distinct passing controls; final complete orphan harness13 passes after oracle correction. Both kernel target checks pass. No full-suite, guest boot or performance measurement. Only miniature/8MiB/32MiB synthetic fixtures used. |

Eight more historical mechanisms were verified repaired and moved via CLI to fixed archive: KI1004/1007→d0023afed (completed nested writeback/shared neighbor survive enclosing error); KI0984/0995→d4698b889 (orphan failure anchor/ctime); KI0987/0988/0989→4628f94dd (freeze/thaw, failed shutdown clean-state prevention, reserved orphan rejection); KI1095→29d47b671 (retained mount-idmap/ACL domains). Existing named evidence is preserved in the corresponding issue rows; this is reconciliation, not eight new source fixes. Fresh corrected orphan fault coverage also validates KI0984.

KI0997 was held open at B3676 because external-xattr controls still used the invalid hello.txt fixture. Sourcef4fe344c5 completes checker-valid durable cleanup/retry evidence through the existing recovery owner; the row is now closed. Whole-operation rollback was not restored.

| Status | Branch | Remaining VFS mechanism | Evidence boundary |
|---|---|---|---|
| OPEN | B3676-ext4-wide-count-finalization | KI1062/1066 clone owner/root | Clone owner still lives in metadata inode-private state; cloning API receives mount root rather than walked subtree and pins source namespace. Existing retention test validates that old shape, not per-open lifetime or anonymous subtree ownership. |
| OPEN | B3676-ext4-wide-count-finalization | KI1064 atomic graft | Source consumed before preparation; reservations happen node-by-node and partial attachment can return success. Missing first/later-node mount-limit refusal controls preserving source and destination. |
| OPEN | B3676-ext4-wide-count-finalization | KI1067 mount accounting | Reservation decrement still uses load/store; commit exposes pending decrement before live increment. Existing sequential cycle cannot prove concurrent conservation at cap. |
| OPEN | B3676-ext4-wide-count-finalization | KI1076 failed-open release | OPENED transition absent and final release unconditionally calls close/release. Existing failed O_DIRECT validation is post-open, not failing backend-open coverage. |

## B3675 canonical bitmap-byte ownership

| Status | Branch | Contract | Evidence / limit |
|---|---|---|---|
| MERGED / FOCUSED-PASS | B3675-ext4-bitmap-state-owner | KI1104 duplicate allocation | Baseline prefetch+batch returns block25 twice. Sourcebecb8759d removes block_bitmap_cache; allocation and prefetch read canonical metadata, with descriptor-selected initialization/checksum validation. No key-unit workaround or competing byte map. |
| FOCUSED-PASS | B3675-ext4-bitmap-state-owner | Derived scan indexes | Existing optimize_scan policy selects index maintenance once per allocation request. One packed bitmap walk derives both orders; PA/pending-free mask release invalidates affected groups. Normal stop/commit/error preserves unrelated indexes; full replay alone resets all. Reintroduced blanket reset is RED; retained indexes GREEN in immediate/batch and journal/no-journal modes. |
| FOCUSED-PASS | B3675-ext4-bitmap-state-owner | Integrated checks | Allocator units50 plus retained-index unit1 and native34 =85 passing focused checks; native includes bitmap owner3, allocator4, multi-group conformance1, PA publication2, pending frees2 and journal22. Both kernel target checks pass. Narrow independent source review found no blocking ownership/lock/progress/error/mask edge. No fresh guest/full suite. |
| MEASURED / NO SPEEDUP CLAIM | B3675-ext4-bitmap-state-owner | Native allocation hot loop | Interleaved same-CPU samples54/revision: baseline main1d5b78754 median2776ns, candidate2823ns (1.017x). Correct unprefetched input,128 allocations/sample. Initial eager bit-scan4178ns was rejected; packed summaries and disabled-index work removal followed. Native hosted scope, not Linux syscall parity. Logs B3675-cost-ab.{log,json}; source B3675-allocator-cost.rs under /home/nd/ai/ext4-current. |

A legacy balloc_uninit_e2fsck target unexpectedly exercised full-desktop image copies (7 cases passed before termination reached the already-completed process). Its owned temporary directory was verified removed. This was outside the requested fixture scope; CLAUDE.md now requires inspecting fixture inputs and explicit authorization before retained-media copies. Final focused runs use miniature/bounded synthetic images. No persistent VM copy remains from that run.

## B3674 stripe contract coverage

| Status | Branch | Owner boundary | Evidence |
|---|---|---|---|
| MERGED / FOCUSED-PASS | B3674-ext4-stripe-contract-coverage | KI1103 normalized allocation contract | Source4692bc37c preserves exact fallocate stripe preference and verifies normalized fresh-write/append contiguous initialized mapping, full data and independent reopen. Existing goal unit checks exact-stripe alignment and larger unaligned-goal acceptance. No production allocator change. |
| FOCUSED-PASS | B3674-ext4-stripe-contract-coverage | Test-only reconciliation | mount_opt_effects_image25 plus actual goal unit1 pass; no kernel rebuild because source is unchanged from prior both-target checks. Test parent460 and allocation child135 lines. No new guest/full suite or performance measurement. |

## B3673 checkpoint and request payload ownership

| Status | Branch | Owner boundary | Evidence |
|---|---|---|---|
| MERGED / FOCUSED-PASS | B3673-ext4-checkpoint-borrowed-images | KI1101 retained checkpoint bytes | Source8e24ef37c borrows latest pending images through existing shared target writer; removes clones of obsolete versions and selected payloads. Payload identity control RED with cloning/GREEN with borrowing. |
| MERGED / FOCUSED-PASS | B3673-ext4-checkpoint-borrowed-images | KI1102 request allocation transfer | Owned target/body buffers move through canonical alignment/priority builder; synchronous body requests return buffer for reuse. Request pointer, alignment refusal and priority checks pass. No additional byte registry or write path. |
| FOCUSED / BASELINE FAILURE | B3673-ext4-checkpoint-borrowed-images | Validation | Units10+journal22+fsync16+mount24 pass; mount stripe fresh-write assertion fails unchanged on main01bcc39e6 (KI1103). Both kernel checks pass. No full suite, new guest boot or matched latency result. |

KI1103: normalized preallocation enlarges fresh four-block write requests, so free-goal acceptance need not enforce stripe alignment. Existing allocator unit pins exact-stripe versus larger-request behavior; integration coverage must reflect that contract. Do not change goal-first production policy to satisfy its unsupported absolute alignment assertion.

## B3672 checkpoint pass ownership

| Status | Branch | Owner boundary | Evidence |
|---|---|---|---|
| MERGED / FOCUSED-PASS | B3672-ext4-journal-layout-owner | KI1100 repeated journal setup | Sourced593e3cc3 retains one pass-local reader/header across dirty-record validation, home writes and clean-tail retirement. No persistent cache or admission change. Read-count control RED3/GREEN2; independently reopened image is clean. |
| FOCUSED-PASS | B3672-ext4-journal-layout-owner | Checkpoint and recovery | New native unit1 plus journal_image22 and fsync_commit_image16 pass; both kernel target checks pass. No full suite, new guest boot or matched latency result. KI1093 full credit contract remains open. |

## B3671 journal admission sequence

| Status | Branch | Owner boundary | Required contract / current evidence |
|---|---|---|---|
| MERGED / FOCUSED-PASS | B3671-ext4-journal-credit-admission | Handle identity | Immediate and batch bodies use the existing handle map; scoped nesting and last-context notification replace the implicit immediate-mode predicate. Source47ad3753d: 67 focused checks and both kernel target checks pass; missing immediate registration produces RED, restored registration GREEN. Ordinary outer handles stop before publication; sealed private mode/history/recovery publishers retain their distinct contracts. |
| DESIGN | B3671-ext4-journal-credit-admission | Journal geometry and credits | Mounted immutable layout/format implemented by063118cb1; credit reservation and restart remain OPEN. Existing cursor and journal_used/pending-checkpoint state own log position and occupancy. Existing handle map owns unspent metadata/revoke budgets; running buffer/forget membership owns consumed counts. Compute exact descriptor/data/revoke/commit footprint, never a fixed block threshold. |
| DESIGN | B3671-ext4-journal-credit-admission | Admission and progress | Blocking capacity admission precedes locks needed by writeback; nonblocking extension cannot replay closures. Reserved asynchronous completion capacity is distinct from active handle membership. No credit wait beneath page/mapping locks or DIO drain. |
| DESIGN | B3671-ext4-journal-credit-admission | Bounded operation migration | Writeback batches admit before invalidation/dirty transfer; immediate write/mmap admit before page locks; DIO reserves conversion at submission; truncate/fallocate prepare admission before DIO/mapping exclusion. Ordered commit needs a progress-reserved path rather than competing for the capacity it must release. |
| DESIGN | B3671-ext4-journal-credit-admission | Atomic namespace and resources | Reserve full operation plus cleanup before inode/EA allocation or directory capacity growth, then claim exact deduplicated publication ranges. No restart while an allocated initialized inode/EA lacks persistent reachability or recovery ownership. |

Final namespace publication alone, before block retirement/quota/growth, bounds distinct metadata at unlink/rmdir4, hardlink4, existing-destination rename8, exchange8 and absent-destination rename6; whiteout adds one inode. These are publication bounds, not complete operation budgets. Final namespace revokes are zero; physical teardown has its own typed free/revoke demand. Quota qtree growth and EA replacement need actual geometry, not per-class constants.

Handle ownership unification is committed; it does not close KI1093 or complete a credit engine. The existing commit-size check, fixed batch watermarks and allocation-capable callbacks beneath mapping locks remain outstanding until all producers and completion paths are migrated.

## B3670 truncate preparation

| Status | Branch | Invariant | Evidence / remaining validation |
|---|---|---|---|
| FIXED / MERGED | B3670-ext4-truncate-lifecycle | KI1098: one prepared truncate lifecycle | Both regular truncate and size-setattr enter one preparation/publication/completion owner. Actual dquot references and resident tail frame are retained before mapping publication; suffix retirement and cache completion require no record lookup or refill. Publisher returns actual block accounting; warning delivery follows mapping unlock. |
| FOCUSED-PASS | B3670-ext4-truncate-lifecycle | Cancellation and quota ordering | VFS quota preparation4, five native truncate/cache cases and VFS quota preparation4 pass. Moving record acquisition after mapping publication makes native control fail with rawEOF4113 versus original12288; restoring ordering passes. Not a full suite or guest qualification. |
| FOCUSED-PASS | B3670-ext4-truncate-lifecycle | Integrated checks | Clean-tail reclaim and 20 affected extent/legacy/shift cases pass. Both final kernel target checks pass; debug-fillverify harness compiles. No new guest boot or full-suite result. KI1099 post-EOF mapped-byte exposure reproduced RED and repaired via the same prepared cache owner, covering shrink and growth. |

KI1099 growth control: a writable last-page store beyond the old byte EOF became visible after growth (runtime RED). Preparing cache retirement from min(old live EOF,new EOF) fixes both truncate/setattr; sync and independent reopen verify the valid prefix and zero extension. No additional cache or byte snapshot.

Fixing source27bf9b6e3 closes KI1098/1099 with 29 focused passing checks: native truncate5, VFS quota4, affected mapping20. The growth control and postpublication acquisition control each show actual RED/GREEN. Integration/guest limitations remain separate.

## Active implementation evidence

| Status | Branch | Contract | Focused evidence / remaining boundary |
|---|---|---|---|
| MERGED / FOCUSED-PASS | B3669-shared-metadata-rollback | Current metadata and revoke ownership | Eviction/prefetch and metadata-to-data reuse reproduced before repair; 20 lifetime/reuse cases pass. Canonical current-byte owner replaces parallel byte stores; free owner emits revokes and retires checkpoint versions only after freeing commit. |
| MERGED / FOCUSED-PASS | B3669-shared-metadata-rollback | Namespace, xattr and mapping publication | Extent7, legacy6, namespace3, xattr10 and quota-insert2 focused passes; current-field mapping deltas preserve unrelated fields. Joined ACL mode/storage failure+reopen adds one pass. |
| MERGED / FOCUSED-PASS | B3669-shared-metadata-rollback | Writeback inode-read error (KI-1091) | ec6f1c589 restores claimed dirty granules and reports preparation error. Injected-failure regression fails with old fallback and passes with repair; retry/reopen verifies bytes. |
| MERGED / FOCUSED-PASS | B3669-shared-metadata-rollback | Unpublished resource cleanup | Valid quota media: 13 cases pass, including ten injected cleanup faults with closed admission and independent recovered baseline/checker, plus three recoverable controls. Other synthetic quota fixtures need classification (KI-1096). |
| MERGED / FOCUSED-PASS | B3669-shared-metadata-rollback | Descriptor-local inode reads (part of KI-1092) | Three new structural cases plus nine selected existing descriptor checks pass: one descriptor lookup, two metadata lookups per known inode with readahead disabled, independent of total groups. Full-table positive control remains table-sized; no syscall latency claim. Global store scans remain open. |
| MERGED / FOCUSED-PASS | B3669-shared-metadata-rollback | ACL owner and mount identity | VFS owner4, syscall model3, fs xattr22 plus zero-value removal API1, f2fs ACL10, overlay mapped1 and existing copy-related62 pass. Backend ACL hook joins storage+mode; actual path map reaches xattr syscall and directory search. Overlay retains mounted path owners; both kernel target checks pass; other identity-only namespace callers and desktop qualification remain. KI-1095 stays open. |

These are named contract results, not full candidate, desktop, performance or compatibility qualification. Source repairs merged through PR7732 at main8fc7ee79b. The supplied project-stats.md snapshot is committed on B3670. These statuses describe repaired contracts and named checks, not full compatibility qualification.

## Integration checkpoint

Seven specific repair rows are fixed and merged through PR7732: KI-1087/1088 (01ee7c70d), KI-1089/1094 (fe6b2b957), KI-1090 (43ae27eb9), KI-1091 (ec6f1c589), KI-1097 (29d47b671). This does not close their surrounding compatibility and fault-injection coverage.

Both release-profile kernel target checks pass. Four focused error-owner controls pass. Shift controls cover all seven affected cases across the full run and corrected named rerun; removing mapped-page revocation produces RED, restoring it GREEN. Current x86 source43ae27eb9 builds and boots using retained existing disks: 4GiB,2vCPUs,KVM. GNOME Shell marker at12.580s and QMP screendump verifies rendered desktop. VM remains running for user application testing; this is boot/render evidence, not full desktop or filesystem qualification.

Raw repository spec lint reports 4,861 findings. Findings on newly changed function lines were corrected; raw lint remains red and is not a pass. Existing lint infrastructure rows remain open.

Performance reconciliation: current writeback_inode has one production caller, rename replacement admission, not fsync. It still scans the dirty-store list; the existing per-mount (inode,generation) index can replace that lookup. Reclaim still scans all stores and pages per victim; ordinary buffered pages lack complete PMM-to-address-space backing ownership. Unify that owner before deleting scans, never add a second PFN registry.

## Current baseline and audit boundary

- Main: `65b12868a`, PR7733 merged. Active checkout: `/home/nd/oxide/kernel-B3657`, branch `B3671-ext4-journal-credit-admission`, from that exact merged main. Only main and this active worktree/branch remain; source has no uncommitted candidates.
- User accepted implementation goal after the unified audit: build out this plan without split ownership or hacks. Root implements the metadata/journal foundation first; exclusive same-checkout lanes implement namespace/ACL/overlay and ext4 xattr publication; root alone builds/integrates. No extra worktrees or VM disk copies. The preceding audit itself made no source repairs or builds.
- Inventory: 237 Rust files / 36,943 lines under ext4/src, including internal tests; 132 Rust files / 24,954 lines under ext4/tests. This is an architectural and production-path audit, not a claim that every line or failure interleaving is proven.
- Read-only lanes: root owns VFS/syscalls, inventory, feature admission, performance and consolidation; mapping owner covers extent/legacy/page-cache integration; namespace owner covers directories/inodes/orphans/xattrs/quotas; journal owner covers commit/checkpoint/recovery/block durability/error/lifecycle. Exclusive scopes; no competing implementations.
- Local behavioral reference verified at 7.2-rc4. Target shape: canonical VFS inode/address-space and buffer lifetimes, journal transaction/checkpoint/revoke ownership, explicit allocation cleanup and bounded transaction restart. Independent implementations/tests only.
- Evidence levels: REPRODUCED = actual failing runtime control; SOURCE = confirmed control flow with a missing guarantee, runtime consequence still needs reproduction; CANDIDATE = changed code without final qualification; HISTORICAL-PASS = named earlier revision/run, not a current integrated pass.
- Current integration evidence: both kernel target checks pass; x86 linked candidate renders GNOME. Focused mapping, namespace, xattr, quota, ACL, journal, cache and failure checks are recorded above. No fresh full native suite, ARM desktop run or final independent shutdown/media qualification was performed for this cohort.

## Historical foundation development evidence

| Status | Branch | Contract | Evidence / remaining gate |
|---|---|---|---|
| REPRODUCED | B3669-shared-metadata-rollback | KI-1087 eviction and prefetch | B3669-metadata-lifetime-before.log: both actual controls return root uid0 instead of committed313 |
| CANDIDATE | B3669-shared-metadata-rollback | One readable metadata image | MetadataEntry.current owns immutable Arc bytes; running_buffers retains LBA membership only; checkpoint refs retain current images while frozen versions await durable home publication; old metadata_cache image map removed |
| CANDIDATE | B3669-shared-metadata-rollback | Clean reclamation/read completion | Clean ordered index contains no duplicate bytes; reclaim preserves active read/write identities, prefetch cannot replace current/pinned bytes, owners and waiters retry stale completions |
| CANDIDATE | B3669-shared-metadata-rollback | Failure and mode boundaries | Failed immediate publication retains running ownership behind existing abort gate. Integration exposed a removed immediate/batch mode check; restored it and added lifecycle regression. Three affected fast-recovery cases pass after repair |
| OPEN | B3669-shared-metadata-rollback | Foundation qualification | Metadata owner:18 selected native controls and47 selected integration cases pass on the source before revoke integration. No release/guest/media phase exit or merge claim. KI-1088 revoke/forget and KI-1093 credits/restart remain required dependencies |

Revoke integration: `B3669-metadata-reuse-before.log` reproduces old xattr metadata overwriting new inode data through BOTH checkpoint and crash replay. One canonical emitter now supports metadata/revoke records; filesystem forget/revoke and journal-format mode admission candidates are being integrated. These changes invalidate aggregate qualification for the preceding source; rerun affected focused contracts only.

Logs: `/home/nd/ai/ext4-current/B3669-metadata-*.log`. Do not aggregate intermediate-source passes into final qualification.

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
| CANDIDATE | B3669-shared-metadata-rollback | Filesystem error and shutdown policy | Mount error record and existing journal-aborted gate; existing worker/lifecycle persistence | Four focused phase/error-owner controls pass; complete protected-region persistence, panic durability and lifecycle qualification remain open |

Lock graph is a set of operation-specific edges, not a newly invented global filesystem mutex:

- Syscall mount-write admission precedes inode writer exclusion. Namespace operations additionally obey parent/child/rename topology ordering. Generic xattr/ACL mutations must use the same inode writer; low-level hooks must not recursively acquire it.
- Range-changing regular-file operations exclude/drain DIO before mapping invalidation and extent mutation. Writeback uses mapping exclusion without inventing a competing inode lock; mmap/page-mkwrite and raw Mount callers require explicit entry contracts.
- Allocation uses existing group ownership, descriptor ownership and sorted metadata-buffer guards. Orphan publication uses existing orphan ownership and the same prepared-buffer owner. Document actual nested edges per caller, including callbacks and failure cleanup; do not infer safety from lock rank alone.
- Never wait for cache leases, outstanding I/O or journal restart while retaining a lock needed by their completion. Bounded restart must stop the current handle and release/revalidate relevant operation state before committing or reacquiring.
- Short MountState/index spinlocks protect state transitions only; blocking device I/O and teardown run outside them. Verify deferred release under real socket/IRQ/workqueue contexts as well as hosted execution.

## Historical B3669 audit inventory

| Status | Branch | Issue / source evidence | Consequence and unified repair |
|---|---|---|---|
| CANDIDATE | B3669-shared-metadata-rollback | KI-1087: `mount/batch.rs:128`, `mount/metadata/cache.rs:20,57`, `mount/metadata/read.rs:27`, `mount/transaction.rs:65` | Commit clears shadow but committed bytes are evictable before checkpoint; direct-home prefetch also ignores committed ownership. Retain authoritative current bytes until checkpoint/forget; reproduce eviction and prefetch, not increase cache size |
| REPRODUCED / CANDIDATE | B3669-shared-metadata-rollback | KI-1088: `balloc/free_pending.rs:9`, `journal.rs:217`, `journal/checkpoint.rs:96,118` | Reuse begins after freeing commit while older redo/checkpoint images can still target the block; writer has no production revoke/forget admission. Implement canonical forget/revoke lifecycle and prove metadata→data reuse under checkpoint and crash replay |
| SOURCE | B3669-shared-metadata-rollback | KI-1089: `ialloc.rs:323,348`, `rootfs/ops.rs:349` | Link/unlink/rmdir separately publish name, nlink and orphan changes. Extend existing prepared namespace owner to all operations and all inline/linear/indexed representations |
| SOURCE | B3669-shared-metadata-rollback | KI-1082/1084: `xattr/store.rs:55,100`, `xattr/lifecycle.rs:143`, `rootfs/inode/data.rs:361` | Provisional EA refs lack complete error cleanup; old refs can retire before replacement and cached values can disagree after failure; final whole-inode replacement can overwrite unrelated fields. One resource handoff + current-field publication + cache outcome |
| SOURCE / CANDIDATE | B3669-shared-metadata-rollback | KI-1086: `extent_rw/append.rs:280`, `write/mapped.rs:62`, `write/preallocate.rs:86`, `legacy/range.rs:60` | Readers/candidate writers use canonical64 counts while other writers narrow/saturate; legacy publishes a captured absolute count. Migrate EVERY writer/cleanup/quota delta and patch guarded current fields |
| SOURCE / CANDIDATE | B3669-shared-metadata-rollback | `extent_rw/legacy/range.rs:21`, `extent_rw/punch.rs`; KI-1007 | EOF punch policy remains split; new extent range owner and suffix planner are unqualified. One boundary rule and one publication/free owner per mapping format, with shared policy |
| SOURCE | B3669-shared-metadata-rollback | KI-1090: `rootfs/inode/fallocate.rs:103`, `rootfs/framecache/invalidate.rs:85` | Mapping shift succeeds before cache invalidation whose error is suppressed. Cache/delalloc/mapping transitions must have a defined recoverable or abort outcome |
| SOURCE | B3669-shared-metadata-rollback | KI-1091: `rootfs/framecache/writeback.rs:134` | Inode read failure becomes size0 and writeback continues. Preserve original failure and dirty retry ownership |
| OPEN / CANDIDATE | B3669-shared-metadata-rollback | KI-1081/1083/0997/1004/1007 | Pending frees, normalized PA grants/leases and create charge callbacks have focused passes; commit-pressure restart, double-failure cleanup, complete caller migration and integrated accounting remain unqualified |
| OPEN / CANDIDATE | B3669-shared-metadata-rollback | `mount/errors.rs`, `journal/recovery.rs`, `rootfs/ops/mountfs.rs`; KI-0980/0988/1036/1037 | Error policy, recovery-history preservation, final clean stamp and retained desktop-media diagnostics require end-to-end proof; success cannot discard cleanup or durability failures |
| SOURCE | B3669-shared-metadata-rollback | KI-1093: `mount.rs:149`, `mount/transaction.rs:123`, `journal.rs:144`, `mount/batch.rs:191` | Handles admit mutation without journal credits; capacity is checked after staging. Reserve metadata and revoke credits before mutation; define extend/stop/unlock/revalidate/restart per operation |
| SOURCE COST | B3669-shared-metadata-rollback | KI-1092: `mount/blocks/inode.rs:15`, `mount/metadata/descriptors.rs:15`, `rootfs/framecache/dirty.rs:59,150` | Known-inode reads copy whole GDT; per-inode fsync scans global stores; reclaim copies/scans stores per victim. Remove repeated unrelated work through existing owners, after lifetime/correctness contracts; no measured speed claim yet |

## Current inventory reconciliation

Current live inventory is35:22 ext4-owner items plus13 VFS-owner items (17 DEFECT,5 MISSING,8 PERF,5 COVERAGE). Twenty-four historical repairs are archived against their original fixing source. Conversion prerequisite KI1107, retry/claim/decoder KI1108/1109/1110 and mounted format authority KI1111 are now closed; previously omitted KI0974 remains routed for qualification of its earlier stale-root repair. These are open work items, not35 newly reproduced bugs; broad guest, durability and format qualification remain separate exit gates.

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

Order is dependency-driven. Independent read-only analysis may overlap; implementation has exclusive files/invariants and one integrator. B3669 candidate code must be reviewed/reworked to this plan before qualification; prior investment is not a reason to merge it. No wholesale rewrite or new cache/registry is authorized by the existence of a defect.

## Historical issue reconciliation

| Status | Branch | Existing issue | Current code / remaining proof |
|---|---|---|---|
| RECONCILE | B3669-shared-metadata-rollback | KI-0979 recovery partial success | Current scan, revoke walk, data-read and home-write failures propagate. Reproduce named read cuts before reimplementing |
| RECONCILE | B3669-shared-metadata-rollback | KI-0980 replay durability | Current recovery flushes target before log retirement when barriers are enabled. Verify actual failure ordering/device contract |
| RECONCILE | B3669-shared-metadata-rollback | KI-0986 format/fast-commit | Scan/apply and reserved geometry exist. Verify all admitted feature combinations; do not rebuild present mechanisms |
| RECONCILE | B3669-shared-metadata-rollback | KI-0988 shutdown error loss | Current shutdown propagates failures before clean stamp. Remaining caller reporting, failure aggregation and dirty-media proof must be isolated |
| RECONCILE | B3669-shared-metadata-rollback | KI-0303 checkpoint/performance | Multiple pending checkpoints now exist; old single-pending description is stale. Current lifetime/copy/amplification issues remain |
| OPEN | B3669-shared-metadata-rollback | Error-history candidate | Numeric ErrRecord preservation is not preservation of the complete protected disk error region; review replay-exclusive ownership and panic-event durability |

## Complete live-work routing

All35 matching live ledger IDs have exactly one primary group below. Branch labels in this routing table are audit provenance; current execution ownership is the branch boundary and guarded issue claims. These are work items, not a claim that all historical defects remain reproducible. Kernel dependencies stay with their canonical subsystem; filesystem symptoms do not establish ext4 causality.

| Status | Branch | Primary group | Ledger IDs | Route / remaining reconciliation |
|---|---|---|---|---|
| RECONCILE | B3669-shared-metadata-rollback | Historical boot/damage symptoms | KI-0005, KI-0017, KI-0022, KI-0023, KI-0024, KI-0974 | KI0974 was omitted from this routing: original stale frame-store root removed in7d9065450, dedicated stale-root/reuse and fresh guest qualification remain. Keep original observations; correlate current root/home media and boot failures before assigning mechanism. Steps2,5,6,10. |
| OPEN | B3669-shared-metadata-rollback | Metadata, recovery and lifecycle | KI-1036, KI-1037 | Steps1,2,6. Existing code may already repair historical mechanisms; current faults/media establish closure. |
| OPEN | B3669-shared-metadata-rollback | Allocation, accounting and restart | KI-0007, KI-0100, KI-0938, KI-0961, KI-0999, KI-1093 | Steps2,3,4. Include zero-space, fragmentation, large counts, quota and partial cleanup. |
| OPEN | B3669-shared-metadata-rollback | Measured performance | KI-0033, KI-0035, KI-0039, KI-0303, KI-0993, KI-0994, KI-1068, KI-1092 | Step8 after relevant correctness dependencies. Historical ratios are not current measurements. |
| OPEN | B3669-shared-metadata-rollback | Feature and compatibility surfaces | KI-0094, KI-0111, KI-0957, KI-1096 | Steps7,9. Consumer/admission/runtime proof, including DAX and the incomplete ext4/039 run. |
| DEPENDENCY | B3669-shared-metadata-rollback | VFS and other kernel owners | KI-0003, KI-0066, KI-0946, KI-1029, KI-1033, KI-1062, KI-1064, KI-1066, KI-1076 | Steps1,5,6,10. Pathname races, overlay ACL rewrite, device identity, alias uniqueness, VMA vm_file ownership, cloned-tree lifetime/root/atomic graft, failed-open versus fully-open release. Repair in canonical subsystem, not ext4. |

## Feature and coverage matrix

| Status | Branch | Surface | Present / gap / required proof |
|---|---|---|---|
| PARTIAL | B3669-shared-metadata-rollback | Geometry, checksums, 64-bit, flex/meta groups, sparse super, huge files | Admission/codec/validity owners exist; complete count writers, large geometry and malformed-media bounds need qualification |
| PARTIAL | B3669-shared-metadata-rollback | Direct/indirect/extents, inline files/dirs/symlinks, indexed/casefold dirs | Distinct valid disk formats must remain; share policy, publication and lifetime rather than force one format. Fault/restart coverage incomplete |
| PARTIAL | B3669-shared-metadata-rollback | Full journal modes, barriers, checksums, async commit, nojournal | Owners exist; current-buffer lifetime, revoke/forget, bounded credits/restart and error durability block maturity |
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

No matched timing run exists for merged main8fc7ee79b. The latest B3657 survey predates this merge and contains 16 operation shapes. It records open+close1.92x, named stat1.41x, pread4KiB3.61x, pwrite4KiB3.17x, nullwritev6.70x, madvise3.90x, message pair3.33x and empty poll2.97x Linux time. Complete timings: scratch/B3657-syscall-survey.csv. No measured 1:1 claim. Descriptor-local reads prove bounded metadata work only.

## Historical E4 inventory and evidence

The following records describe earlier candidates/runs. DONE means its recorded milestone passed then; it does not supersede the gaps and gates above. In particular E4-17 is not current whole-allocator qualification, E4-00 is not a current clean suite, and old ARM boot success does not close retained-media diagnostics.

| ID | Priority | Current gap | Depends on | Exit evidence |
|---|---|---|---|---|
| E4-00 | DONE | The ext4 baseline and fixture ownership are frozen. The package suite passes in parallel, all workspace test targets build independently, and the real-root workloads use the caller-selected image without shared mutable fixtures. | baseline | 375 unit tests plus image suite; 177 isolated workspace test-target builds; serial real-root workload on both GNOME images |
| E4-01 | DONE | Owned concurrent block reads are the ordinary ext4 file-read path. The focused concurrency harness, byte-for-byte real-image reads, serial 7/7 real-root workloads on both arches, target checks, and current boot smokes are green. | E4-02 | concurrent read stress, serial 7/7 real-root workload on both arches, byte-for-byte image validation, no boot regression |
| E4-02 | IN-PROGRESS | B3658 extent-root lifetime repair and stale-frame read qualification remain under KI-0974. Metadata/frame ownership has canonical shared reads, generation fencing, frame-identity retry, failed-owner retry, and first-completion retention. The synchronous metadata-read contract has no cancellation point: the owner waits for completion, publishes the result, then removes in-flight ownership. | baseline only | one cache/request ownership model, injected completion/error tests, no stale-frame publication; cancellation is not part of this synchronous contract |
| E4-03 | IN-PROGRESS | B3658 live-size, dirty-prefix, and mapping-change qualification remains under KI-0976, KI-0977 and KI-0982. Canonical size publication and short-fill retry handling are in place. The complete ignored real-root harness passes serially on both GNOME root images, including VFS journald writes, merged-usr symlink walks, metadata churn, and remount checks; x86 full GNOME/Firefox and ARM SMP=2 graphical resolver checks pass. | E4-02 | serial 7/7 real-root workload on both arches; provenance identifies the failing boundary; live GNOME read survives |
| E4-04 | IN-PROGRESS | B3658 committed-prefix, replay read-error and orphan restart qualification remains under KI-0978, KI-0979 and KI-0984. Journal replay stale-cache `EIO` is fixed and quota replay coverage is present. The complete ignored real-root harness passes serially on both GNOME root images, including batched journald persistence, writeback, and remount checks. A real dconf database overwrite and a newly allocated dconf database both survive frame-cache writeback, journal flush, and remount. | E4-02, E4-05 | serial 7/7 real-root journal workload on both arches, crash/replay matrix, real dconf allocation/write/persistence |
| E4-05 | IN-PROGRESS | B3658 recovery barriers, ordered-data lock lifetime and final clean-state publication remain under KI-0980, KI-0988 and KI-0992. Retained pending checkpoint images, coalescing, journal-space accounting, and clean-publication state are implemented. Journal commit records use a distinct device-write phase. The crash/replay matrix covers torn commit, descriptor, data, publish, and checkpoint boundaries; quota replay and write-amplification coverage are green. | E4-01, E4-02 | 18 journal image tests, 5 quota replay tests, 40-page writeback at 0.25 device writes/page, batched-create accounting, repeated boot/perf evidence |
| E4-06 | IN-PROGRESS | Journal-format admission and feature-specific recovery remain open under KI-0986. Async journal commit option and JBD2 ordering owner are implemented and validated. Shared crash/replay coverage is tracked under E4-05. | E4-01, E4-05 | option validation and async commit ordering complete; shared crash/replay matrix under E4-05 |
| E4-07 | IN-PROGRESS | Original dirty KEEP_SIZE, unwritten EOF and allocation-failure mechanisms are repaired/archived under KI-0985/0991/0996; broad guest qualification remains. Exact physical preallocation ownership, failed-claim rollback, contiguous locality-tail consumption with Linux-style size re-bucketing, Linux's `fls(len)-2` average-fragment buckets, the bounded three-order best-available scan fallback, bounded multiblock extent selection, and inode-PA release on truncate, punch-hole, range shifts, final orphan eviction, last-writer release, ENOSPC discard, and mount teardown are covered. | E4-01, E4-02, E4-05 | allocator model tests, fragmentation/failure tests, e2fsck-clean images, full ext4 matrix |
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