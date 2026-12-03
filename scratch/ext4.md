# ext4 program — unified repair plan

Reconciled 2026-12-03 at `4333f3132`. This is the single current execution plan. The issue ledger owns defects; `scratch/C1583-ext4-cases.csv` owns case mappings; `scratch/C1583-ext4-compatibility.md` owns historical run evidence. Branch notes describe implementation only and must not become competing plans. Historical sections below are evidence, not current completion claims.

## Current branch boundary

The ext4 sysfs cohort is complete at B3834. C1608 completes the hash KUnit cohort and fixes KI-1361. C1609 completes the six directory-iteration contracts and fixes KI-1366 with Linux-shaped per-open hash ordering, cookies and llseek. C1610 classifies all six ioctl registrations and routes the absent surfaces as KI-1368..KI-1371. F1661 completes KI-1368's shared superblock-copy mutation owner, F1662 completes the typed GET/SET filesystem UUID ABI, F1663 completes the tune-parameter ABI through the same owner, F1664 completes KI-1369's boot-loader inode exchange, F1665 completes KI-1370's shutdown, extent-state and checkpoint ioctls, and F1666 completes KI-1371 through the shared fs-verity engine and ext4's orphan-owned hidden-metadata lifecycle. C1611 reconciles the KUnit inventory to the mandatory Linux 7.2-rc4 reference. B3845 closes F1666's missing standalone `fs` test dependency. C1612 maps the final five allocator cases, leaving all 18 current KUnit registrations represented. C1614 completes the first shared-scratch quick fstests batch: ext4/023, /049, /058 and /271. B3858 closes KI-1092 by removing the remaining unrelated global file-store reclaim scans through the canonical PageMeta mapping owner.

| Status | Branch | Boundary | Evidence |
|---|---|---|---|
| DONE | D1558-ext4-stability-plan | Reconcile plan, case inventory and live issue routing | Current main and CSV inspected; no production edit |
| FIXED / MERGED | B3764-vfs-hosted-cleanup-drain | KI-1256 VFS qualification dependency | One explicit quiescence boundary drives the existing deferred file then mount owners; nine previously red targets plus a fixed-point callback control pass |
| FIXED / SOURCE 49f44b3 | B3765-ext4-dax-extension-cleanup | KI-1265 DAX extension durability | KEEP_SIZE-only allocation; completed-prefix publication and failed-tail retirement use existing truncate/orphan owners; focused recovery and both target checks pass |
| RECONCILED / B2677 | B3766-ext4-write-amplification | KI-0305/KI-0306 historic checkpoint write amplification | Existing write-source attribution found the canonical running-transaction owner retained committed blocks; B2677 retired them and measured checkpoint writes 377,885 -> 3,907 and volume 15,446 MiB -> 25 MiB |
| RECONCILED / B3692 | B3767-ext4-hosted-gate-reconcile | KI-1141 ext4 hosted-gate blocker | Obsolete non-waiting flush and standalone EA-inode put helpers were removed with their superseded paths; 182 crates now type-check independently |
| FIXED / SOURCE 10ac65c89 | C1602-ext4-orphan-contracts | KI-1272 orphan lifecycle coverage and media admission | Canonical geometry admits the 2 MiB minimum; all 22 registrations map to real-media lifecycle controls; corrupt-tail and corrupt-chain publication controls pass |
| FIXED / SOURCE 34b8a20d9 + ad28b7b65 | C1603-ext4-superblock-contracts | KI-1307..KI-1310 superblock and descriptor admission | Dynamic inode/descriptor fields, directory hash version, filesystem/device geometry and descriptor metadata ownership reject malformed media before publication; 12-case mapping remains KI-1306 |
| FIXED / SOURCE 064075070 | C1606-ext4-superblock-coverage | KI-1306, KI-1317..KI-1321 superblock lifecycle contracts | All 12 registrations map with zero unmapped; format selectors, ext4 maxbytes, disk stripe hints, legacy GDT CRC16 and BIGALLOC cluster reserve follow Linux owners; KI-1322 records the honest partial indirect-bitmap ceiling |
| FIXED / SOURCE 6d5b73ee1 | B3799-ext4-indirect-maxbytes | KI-1322 legacy indirect-bitmap file-size ceiling | Mount publishes pointer-tree and i_blocks bound; inode format selects the extent or bitmap ceiling for buffered/direct writes, fallocate and setattr; real VFS boundary and positive control pass |
| FIXED / SOURCE 3f8bc0d95 | C1607-ext4-sysfs-coverage | KI-1325 five sysfs lifecycle and attribute registrations | One adapted and four partial mappings name live Oxide controls; KI-1326 owns every omitted writable or computed surface |
| FIXED / SOURCE c2f531a31 | B3804-ext4-sysfs-controls | KI-1326 writable controls and delayed-allocation diagnostic | Readahead and reserve stores mutate canonical hot-path owners; privileged error injection records through the filesystem error owner; delayed reservations have a distinct live counter |
| FIXED / SOURCE ff8dd6ae0 | B3810-ext4-sysfs-diagnostics | KI-1334 allocation-retry and journal-task diagnostics | Three-retry exhaustion increments one mount counter; the report names the persistent kflushd task that owns periodic commits |
| FIXED / SOURCE ba8926889 | B3812-ext4-sysfs-inode-goal | KI-1336 inode allocation goal slice | Sysfs owns one preferred inode number; allocation begins at that inode when it is in range and otherwise retains placement policy |
| FIXED / SOURCE 990ca5ba6 | B3813-ext4-sysfs-zeroout-limit | KI-1336 extent zeroout slice | One live KiB ceiling controls whole-extent initialization versus a real metadata split; zero disables opportunistic whole-extent zeroing |
| FIXED / SOURCE 022f11df4 | B3814-ext4-sysfs-group-prealloc | KI-1336 locality-group preallocation slice | One live cluster target sizes the retained locality tail; zero selects inode policy and values above one allocation group are rejected |
| FIXED / SOURCE 1bee25574 | B3814-ext4-sysfs-stream-threshold | KI-1336 stream-request threshold slice | One live block threshold selects locality-group policy only while the resulting file remains within the configured window |
| FIXED / SOURCE 3a0283f8e | B3815-ext4-sysfs-scan-limits | KI-1336 allocator scan-limit slice | Live minimum and maximum extent counts bound satisfied best-fit and unsatisfied allocation scans; short extents count toward the maximum |
| FIXED / SOURCE 66114fc6e | B3816-ext4-sysfs-order2-limit | KI-1336 power-of-two buddy threshold slice | One live `fls(request_clusters)` threshold gates power-of-two largest-free-order candidates in both optimized selection paths |
| FIXED / SOURCE 9c0e96922 | B3820-ext4-sysfs-linear-scan-limit | KI-1336 linear-group prefix slice | One live group count preserves locality before optimized order-index candidates; the complete walk validates each canonical bitmap once |
| FIXED / SOURCE 6daf8cfb6 | B3821-ext4-sysfs-allocator-stats | KI-1336 allocator-statistics slice | One disabled-by-default sysfs owner gates live request, full-grant, allocated-block and group-considered counters; disabling freezes rather than resets them |
| FIXED / SOURCE 958138b0d | B3822-ext4-sysfs-prefetch-limits | KI-1336 bitmap-prefetch slice | Live batch and per-request ceilings bound canonical bitmap-cache population before optimized order-index selection; zero disables the batch |
| FIXED / SOURCE d23891676 | B3823-ext4-sysfs-trim-threshold | KI-1336 FITRIM threshold slice | FITRIM walks canonical allocation bitmaps under group ownership, masks pending frees and preallocations, returns successful discard bytes, and uses the one sysfs-visible minimum to skip or rescan previously covered groups |
| FIXED / SOURCE 371cee63f | B3826-ext4-sysfs-best-avail-trim-order | KI-1336 best-available trim-order slice | One default-three, maximum-64 order ceiling drives the shared progressive scan-goal generator; zero disables goal reduction without shortening the real allocation request |
| FIXED / SOURCE 5faf7aa2a | B3828-ext4-sysfs-superblock-update-thresholds | KI-1336 periodic superblock accounting slice | Live time and write thresholds gate post-commit work; the existing background owner journals 40-bit write time and lifetime kilobytes from the canonical disk counter baseline |
| FIXED / SOURCE 198bfb4f8 | B3830-ext4-sysfs-rate-limits | KI-1336 filesystem-error rate-limit slice | Live interval and burst values gate the canonical filesystem-error log only; history, notifications and error policy remain unconditional |
| FIXED / SOURCE 7661c25be | B3831-ext4-sysfs-warning-message-controls | KI-1336 warning/message rate-limit slice | Independent live limiters gate runtime MMP warnings and lifecycle messages; counters advance before suppression exactly once per call |
| FIXED / SOURCE be7708749 | B3833-ext4-sysfs-error-report-interval | KI-1336 periodic error-report slice | One daily-by-default live interval drives the canonical error-history snapshot through the existing mount registry; zero synchronously disables and one year is the maximum |
| FIXED / SOURCE 818ffec0e | B3834-ext4-sysfs-final-attribute-audit | KI-1336 final sysfs surface | The compatibility-only writeback bump reads 128; the exact unconditional reference name/mode set is published or accounted for by unavailable source coordinates, and debug-only injection remains configuration-bound |
| FIXED / SOURCE 3c6b81d20 | C1608-ext4-hash-contracts | KI-1361 and two hash KUnit contracts | One context validates the algorithm before every consumer; unknown versions and SipHash without an available key are rejected, both positive controls go red when disconnected, and all seven hash registrations are mapped |
| FIXED / SOURCE bb5da81eb | C1609-ext4-directory-iteration-contracts | KI-1366 and six directory KUnit contracts | Indexed directories use one per-open hash-ordered continuation owner, Linux 64-bit major/minor cookies, hash-space llseek, i_version invalidation and final release; linear directories retain the canonical byte-cursor path. Focused 10/10, ext4 library 680/680 and both target checks pass; KI-1255 and newly routed baseline KI-1367 account for broader-suite reds |
| FIXED / SOURCE 946b02e5a | C1610-ext4-ioctl-contracts | Six ioctl contracts and KI-1368..KI-1371 routing | Existing label, fscrypt, fileattr, generation, move-extents, FITRIM and overhead controls map the applicable behavior. Missing tune/UUID and backup propagation, swap-boot, forced shutdown/state/checkpoint, and fs-verity remain explicit implementation issues rather than false compatibility credit |
| FIXED / SOURCE 6e235df12 | F1661-ext4-tune-superblock-ioctls | KI-1368 superblock-copy mutation owner | The selected copy, group-zero primary and every sparse backup are prepared under the canonical metadata writer in stable order; valid copies are mutated and checksummed together, corrupt backups remain for e2fsck, and `sb=` cannot create a second mutable label owner. UUID and tune ABI wiring remains on KI-1368 |
| FIXED / SOURCE f78759fa2 | F1662-ext4-uuid-ioctls | KI-1368 filesystem UUID ABI | Native `fsuuid` probe/length/flags usercopy, typed VFS commands and capability/feature ordering match the reference contract. GET, `statfs` and swap identity read one canonical live UUID; SET journals every valid superblock copy through F1661's owner |
| FIXED / SOURCE 356fad15b | F1663-ext4-tune-superblock-ioctls | KI-1368 tune-parameter ABI | Native 232-byte GET/SET requests use typed VFS commands, reference validation and capability/write ordering. One locked live tune owner feeds every mutable feature consumer, and the existing all-copy writer persists scalar, feature, seed and mount-option changes without a disk/live split |
| FIXED / SOURCE 1c986baef + 5c4e48a80 | F1664-ext4-swap-boot-ioctl | KI-1369 boot-loader inode exchange | The privileged no-argument ioctl exchanges complete data identity with reserved inode 5 under caller and boot-inode operation locks; one metadata transaction prepares both inode slots before publication, then canonical mapping, quota and VFS owners publish the result |
| FIXED / SOURCE 300c068c0 | F1665-ext4-shutdown-checkpoint-ioctls | KI-1370 shutdown, extent-state and checkpoint ioctls | Five native ioctl contracts reach the canonical filesystem shutdown, metadata-cache, extent-map and journal owners with Linux capability/usercopy/flag ordering, idempotent shutdown and serialized checkpoint erasure; no second state owner |
| FIXED / SOURCE 35e198037 + 5f0f6a683 | F1666-ext4-fsverity-ioctls | KI-1371 fs-verity ioctl lifecycle | Generic usercopy and typed dispatch feed one shared descriptor/Merkle/signature engine used by ext4 and F2FS. Ext4 stores encrypted hidden metadata past EOF under durable orphan ownership, publishes the verity flag with orphan removal, verifies buffered reads, and preserves Linux unsupported-feature and metadata-read behavior |
| FIXED / SOURCE c56aa0e57 | C1611-ext4-inode-contracts | KI-1396 current ext4 KUnit inventory | The generator requires an exact 18-for-18 registration identity match against Linux 7.2-rc4; the matrix retains thirteen mapped cases and only five real unmapped allocator cases |
| FIXED / SOURCE 1971d5486 | B3845-fsverity-test-dependency | KI-1400 standalone fs-verity test compilation | The `fs` crate's source-included ioctl ABI tests declare the same shared fs-verity UAPI owner they compile; all standalone targets build, and removing that edge reproduces the unresolved-crate failure |
| FIXED / SOURCE 4333f3132 | C1612-ext4-mballoc-contracts | Five mballoc KUnit contracts | Canonical bitmap summaries replace Linux's second buddy hierarchy; a repeated mutation control proves exact allocation update, free invalidation/rebuild and index membership, while real-media controls own durable bitmap/counter publication |
| FIXED / MERGED f3b5648e7 | C1614-ext4-fstests-quick-scratch | ext4/023, /049, /058 and /271 | All four unchanged pinned scripts pass on Linux and Oxide; ext4/058 exposed and closed five canonical-owner defects, then passed from merged main with clean offline e2fsck |
| EXIT-GATE | UNCLAIMED | E4-10 final SMP=2 integration | DAX provider and real-image mounts complete; run the one final concurrent both-architecture boot only after all correctness and performance changes |
| OPEN | UNCLAIMED | E4-08 performance | Correctness and coverage classification precede implementation; E4-10 final evidence follows the integrated candidate |

## Stability contract

| Status | Branch | Invariant | Acceptance |
|---|---|---|---|
| ACTIVE | PROGRAM | One owner | One authoritative inode, mapping, metadata-buffer, allocation, journal, dirty/writeback and timer state; remove superseded registries, caches and fallback decisions in the same lane |
| ACTIVE | PROGRAM | Reference shape first | Read the corresponding primary-reference owner and complete call graph before design; encode observable behavior in independent Oxide tests |
| ACTIVE | PROGRAM | Foundation before wiring | Repair the canonical subsystem owner before ext4 consumes it; no ext4 call-site patch for block, MM, scheduler, clockevent or architecture defects |
| ACTIVE | PROGRAM | Lock economy | Retain operation-specific ordering; do not add a filesystem-wide mutex, wait under a completion lock, or scan unrelated global state for inode-local work |
| ACTIVE | PROGRAM | Failure atomicity | Preparation failure publishes nothing; partial-progress APIs expose only durable prefixes; cleanup failure retains a recoverable owner |
| ACTIVE | PROGRAM | Verification | Focused hosted red/green control, real-image persistence and independent checker where storage changes, both target checks, then one final both-architecture boot only for boot-visible changes |

## Dependency-ordered queue

| Status | Branch | Priority | Deliverable | Dependencies / exit gate |
|---|---|---:|---|---|
| DONE | D1558-ext4-stability-plan | 0 | Reconcile current plan, E4 rows, live issues and case counts | Plan names every current owner and gap; no archived or stale row presented as live |
| DONE | B3754-timer-arm-ledger-reconcile | 1 | Revalidate KI-0045 current scheduler/clockevent ownership, then fix the canonical timer state if reproduced | Stale duplicate of KI-0036; current owner and hosted positive control pass; no new implementation |
| DONE / MERGED | B3764-vfs-hosted-cleanup-drain | 2 | Close KI-1256 VFS qualification dependency | Existing deferred owners reach quiescence without synchronous Drop, a new worker, registry, lock or duplicated cleanup state; all affected targets and both target checks green |
| FIXED / SOURCE 49f44b3 | B3765-ext4-dax-extension-cleanup | 2a | Close KI-1265 DAX extending-write durability | Allocation cannot publish disk EOF; full, partial and failed writes converge through existing truncate/orphan recovery ownership; production path compiles on both architectures |
| RECONCILED / B2677 | B3766-ext4-write-amplification | 2b | Close stale high KI-0305/KI-0306 against their original coverage and repair | Current 40-page writeback uses 5 device writes with zero reads; 20 creates use 43 per-op writes or 9 in one running transaction; no new owner, lock or performance mechanism |
| RECONCILED / B3692 | B3767-ext4-hosted-gate-reconcile | 2c | Close stale high KI-1141 qualification blocker against its original repair | Current `make hosted-gate` passes 182 independently checked crates; no allow, annotation, duplicate call path or code change |
| OPEN | UNCLAIMED | 3 | Reproduce and route remaining inode/cache, allocation/reuse, namespace/recovery, xattr/quota, data-coherence and shutdown contracts | Each reproduced gap receives one ledger row and canonical owner before code; stale gaps close with current evidence |
| OPEN | UNCLAIMED | 4 | Complete feature-surface correctness: geometry, formats, journal modes, fast commit, xattr/quota/orphans, DIO/DAX/swap/mmap/reclaim, BIGALLOC, encryption/verity, resize, atomic writes, ioctls and mount options | Independently formatted media, failure cuts, remount/recovery and honest admission; no parser-only feature credit |
| FIXED / SOURCE 10ac65c89 | C1602-ext4-orphan-contracts | 5a | Represent all 22 orphan KUnit contracts and repair the discovered media-admission defect | Two ported, fifteen adapted, five partial and zero unmapped orphan registrations; generator and CSV agree |
| FIXED / SOURCE 064075070 | C1606-ext4-superblock-coverage | 5b | Represent all 12 superblock lifecycle registrations (KI-1306) | Twelve mapped, zero unmapped; real-media failure controls cover applicable admission boundaries; generator and CSV agree |
| FIXED / SOURCE 6d5b73ee1 | B3799-ext4-indirect-maxbytes | 5b | Complete max-size mapping and close KI-1322 | Legacy writes clamp at the final addressable byte; writes and setattr beyond it return EFBIG; extent inodes retain the extent ceiling |
| FIXED / SOURCE 3f8bc0d95 | C1607-ext4-sysfs-coverage | 5c | Represent all five sysfs registrations (KI-1325) | Five mapped, zero unmapped; existing publication and live-value controls pass; missing surface stays explicit as KI-1326 |
| FIXED / SOURCE c2f531a31 | B3804-ext4-sysfs-controls | 5c | Close KI-1326 without inert sysfs files | Writable callbacks reach canonical readahead/reserve/error owners; delayed count covers reserve and writeback; missing-consumer surfaces remain explicit as KI-1336/KI-1334 |
| FIXED / SOURCE ff8dd6ae0 | B3810-ext4-sysfs-diagnostics | 5c | Close KI-1334 computed diagnostics | Retry exhaustion and periodic commit identity reach live sysfs reports; KI-1336 remains the only sysfs consumer gap |
| FIXED / SOURCE ba8926889 | B3812-ext4-sysfs-inode-goal | 5c | Implement KI-1336 `inode_goal` slice | The writable value reaches inode bitmap selection; remaining KI-1336 controls retain their own missing-consumer boundary |
| FIXED / SOURCE 990ca5ba6 | B3813-ext4-sysfs-zeroout-limit | 5c | Implement KI-1336 `extent_max_zeroout_kb` slice | Sysfs and both extent conversion decisions share one live owner; remaining KI-1336 controls retain their missing-consumer boundary |
| FIXED / SOURCE 022f11df4 | B3814-ext4-sysfs-group-prealloc | 5c | Implement KI-1336 `mb_group_prealloc` slice | Sysfs and locality allocation share one cluster-valued owner; mount defaults follow cluster and stripe geometry; zero disables group reservations |
| FIXED / SOURCE 1bee25574 | B3814-ext4-sysfs-stream-threshold | 5c | Implement KI-1336 `mb_stream_req` slice | Sysfs and the group-versus-inode policy decision share one block-valued owner; zero disables group policy for every nonempty request |
| FIXED / SOURCE 3a0283f8e | B3815-ext4-sysfs-scan-limits | 5c | Implement KI-1336 `mb_min_to_scan` / `mb_max_to_scan` slice | Sysfs and the bitmap extent scanner share one pair of owners; exact fits remain immediate while satisfied and unsatisfied searches use their respective limits |
| FIXED / SOURCE 66114fc6e | B3816-ext4-sysfs-order2-limit | 5c | Implement KI-1336 `mb_order2_req` slice | Sysfs and both optimized candidate selectors share one threshold; non-power-of-two and one-cluster requests retain non-buddy criteria |
| FIXED / SOURCE 9c0e96922 | B3820-ext4-sysfs-linear-scan-limit | 5c | Implement KI-1336 `mb_max_linear_groups` slice | Sysfs and optimized allocation share one adjacent-group prefix; zero enters the order indexes immediately and every group remains a once-only bitmap candidate |
| FIXED / SOURCE 6daf8cfb6 | B3821-ext4-sysfs-allocator-stats | 5c | Implement KI-1336 `mb_stats` slice | Sysfs gates counters at the allocation events they measure; normalized bitmap grants count actual allocated blocks while complete requested lengths count success |
| FIXED / SOURCE 958138b0d | B3822-ext4-sysfs-prefetch-limits | 5c | Implement KI-1336 `mb_prefetch` / `mb_prefetch_limit` slice | Sysfs and optimized allocation share geometry-bounded bitmap-cache controls; validated canonical bitmap bytes feed the existing order summaries |
| FIXED / SOURCE d23891676 | B3823-ext4-sysfs-trim-threshold | 5c | Implement KI-1336 `last_trim_minblks` and canonical FITRIM | Capability admission, bitmap-guided free-run discard, returned byte count, per-group coverage invalidation and the sysfs threshold share the mounted filesystem's existing owners |
| FIXED / SOURCE 371cee63f | B3826-ext4-sysfs-best-avail-trim-order | 5c | Implement KI-1336 `mb_best_avail_max_trim_order` | Sysfs and both indexed candidate paths share one progressive scan-goal generator; the request length remains unchanged and values above Linux's 64-order bound are rejected |
| FIXED / SOURCE 5faf7aa2a | B3828-ext4-sysfs-superblock-update-thresholds | 5c | Implement KI-1336 `sb_update_sec` / `sb_update_kb` | Sysfs and journal commit completion share one threshold owner; deferred work persists write time and lifetime kilobytes through the existing mounted-filesystem background lifetime |
| FIXED / SOURCE 198bfb4f8 | B3830-ext4-sysfs-rate-limits | 5c | Implement KI-1336 `err_ratelimit_interval_ms` / `err_ratelimit_burst` | Sysfs and canonical filesystem-error emission share one per-mount limiter with Linux zero and signed-int value semantics; error recording and policy do not depend on log admission |
| FIXED / SOURCE 7661c25be | B3831-ext4-sysfs-warning-message-controls | 5c | Implement warning/message rate limits plus `warning_count` / `msg_count` | Runtime MMP read failure, read-only remount and unmount reach independent per-mount limiters; counters include calls suppressed by the live burst or interval |
| FIXED / SOURCE be7708749 | B3833-ext4-sysfs-error-report-interval | 5c | Implement KI-1336 `err_report_sec` | Existing on-disk errors get Linux's first five-minute report; live changes reschedule one registry-owned deadline, first runtime errors arm it, and disable waits out or invalidates selected callbacks |
| FIXED / SOURCE 818ffec0e | B3834-ext4-sysfs-final-attribute-audit | 5c | Close KI-1336 with the final exact attribute audit | `max_writeback_mb_bump` exposes the reference compatibility value; one independent contract rejects missing, extra, duplicate or wrongly writable unconditional mount attributes while explicitly accounting for unavailable source coordinates |
| FIXED / SOURCE 3c6b81d20 | C1608-ext4-hash-contracts | 5 | Classify and represent the two unmapped hash KUnit contracts | Invalid-version and missing-key behavior reach the canonical directory-hash owner; two adapted controls plus five existing ports leave zero unmapped hash registrations |
| FIXED / SOURCE bb5da81eb | C1609-ext4-directory-iteration-contracts | 5 | Classify and represent the six directory KUnit contracts; fix KI-1366 | Linear and indexed iteration retain one entry-validation owner; indexed iteration adds the Linux per-open hash cursor, collision continuation and llseek shape; all six registrations map with zero unmapped |
| FIXED / SOURCE 946b02e5a | C1610-ext4-ioctl-contracts | 5 | Classify and represent the six ioctl KUnit contracts | Six registrations map to independent observable controls and KI-1368..KI-1371 own every reproduced missing surface; validation and mutation remain in their canonical superblock, inode and VFS owners |
| FIXED / SOURCE 6e235df12 | F1661-ext4-tune-superblock-ioctls | 5 | Implement KI-1368's shared superblock-copy mutation owner | Exact geometry enumerates the selected, primary and sparse-backup copies; one prepared metadata set validates, mutates and checksums them. GET/SET UUID and tune parameters remain on KI-1368 for the next short branch |
| FIXED / SOURCE f78759fa2 | F1662-ext4-uuid-ioctls | 5 | Implement KI-1368 filesystem UUID ioctl slice | Exact request validation and capability/feature gates precede usercopy and mount-write admission; the existing superblock-copy owner persists every UUID copy. Red selected-only control, 681 library cases, 12 image cases, syscall owner cases and both target checks pass |
| FIXED / SOURCE 356fad15b | F1663-ext4-tune-superblock-ioctls | 5 | Complete KI-1368 tune-superblock ioctl slice | Native codec and typed commands preserve capability, usercopy, validation and mount-write order; a serialized live owner and all-copy journaled publication keep every consumer and durable replica unified. Red selected-only control, 682 library cases, 14 version-image cases, 11 syscall-owner cases and both target checks pass |
| FIXED / SOURCE 300c068c0 | F1665-ext4-shutdown-checkpoint-ioctls | 5 | Complete KI-1370 shutdown, extent-state and checkpoint ioctl slice | Native commands preserve Linux admission order and route into one shutdown bit, canonical metadata cache and serialized journal owner. A disconnected shutdown gate fails its control; 682 library, 8 control-image, 14 version-image, 3 swap-image and 13 syscall-owner cases plus both target checks pass |
| FIXED / SOURCE 35e198037 + 5f0f6a683 | F1666-ext4-fsverity-ioctls | 5 | Complete KI-1371 fs-verity ioctl lifecycle | Shared ABI, descriptor, Merkle, signature and verification owners feed typed ext4/F2FS backends. Ext4 enable uses Linux's 64 KiB hidden layout, orphan-owned rollback and flag-last publication; external media, remount, metadata, unsupported-feature, rollback, e2fsck and tamper controls pass |
| FIXED / SOURCE c56aa0e57 | C1611-ext4-inode-contracts | 5 | Reconcile KUnit inventory to the mandatory current reference | Exact source registration identities replace the unavailable 350-case comparison snapshot; stale mappings and unclassified additions both fail generation |
| FIXED / SOURCE 4333f3132 | C1612-ext4-mballoc-contracts | 5 | Classify and represent five mballoc KUnit contracts | All current registrations map; the slow cost case has no threshold assertion and receives correctness-only credit |
| FIXED / MERGED f3b5648e7 | C1614-ext4-fstests-quick-scratch | 6 | Run/classify first shared-scratch quick fstests batch | ext4/023, /049, /058 and /271 pass unchanged on matched guests; merged-main /058 image passes independent offline e2fsck |
| FIXED / MERGED b856e3e69 | B3857-ext4-unlink-final-symlink | 7 | Resolve nine ignored native real-root cases without shared mutable fixtures | All nine cases execute independently on private copies of the bounded checked-in image. The seven B3857 cases cover raw and VFS namespace publication, batched remount durability, bounded metadata churn, symlink walking and tmpfile replacement; final-symlink unlink repair is KI-1446 |
| IN-PROGRESS / SOURCE a8d54f256 | B3858-ext4-global-scan-costs | 8 | E4-08 structural performance repair | KI-1092 global descriptor/writeback premises were already fixed; remaining file-page count and owner discovery scans are replaced by the canonical PageMeta mapping/index. Journal/fsync batching and lookup/open costs remain; matched attribution precedes each change |
| BLOCKED-BY-8 | UNCLAIMED | 9 | E4-10 final SMP=2 evidence and final qualification | One final concurrent both-architecture boot after the integrated performance candidate; zero unmapped applicable contracts, unexplained failures or reproducible blocker/critical/high defects; matched uninstrumented reference/Oxide repeats |


## Completed work — retained evidence

Completed cohort details and intermediate controls moved to [closed cohort evidence](archive/ext4-completed-cohorts-2026-11-30.md). The live issue ledger is authoritative; historical candidate labels in that capture do not reopen fixed issues.

| Status | Branch | Completed owner / issue | Fixing source / evidence |
|---|---|---|---|
| FIXED / SOURCE | C1602-ext4-orphan-contracts | Orphan-file admission and 22 lifecycle registrations; KI-1272 | Source `10ac65c89`. The canonical geometry owner accepts at least 2 MiB for 1/2 KiB blocks and retains the 512-block cap above that boundary. An 8 MiB independently formatted image with a 2 MiB orphan file mounts; one byte beyond the limit is rejected before data-block reads. Corrupt magic/checksum and corrupt-chain publication controls pass. Orphan mappings were two ported, fifteen adapted and five partial in the superseded comparison snapshot. Focused orphan tests pass 38/38, ext4 library 621/621, hosted gate 182 crates, and both architecture feature builds. |
| RECONCILED / SOURCE | B3767-ext4-hosted-gate-reconcile | Independent ext4 host compilation; KI-1141 | B3692 removed `flush_dirty_nowait` after sync publication moved to the canonical commit owner and removed standalone `put_ea_inode` after EA-inode release converged on physical-entry ownership. Both functions named by the stale row are absent; current `make hosted-gate` passes all 182 crates under `-D warnings`. This lane adds no implementation or warning allow. |
| RECONCILED / B2677 | B3766-ext4-write-amplification | Write-source coverage and O(N^2) checkpoint amplification; KI-0305/KI-0306 | B2677 stamps journal, checkpoint, buffered-writeback and direct-write sources, then fixes the diagnosed canonical-owner defect by retiring committed blocks from the running transaction after cache publication. Its matched desktop evidence reduced checkpoint writes 377,885 -> 3,907, checkpoint volume 15,446 MiB -> 25 MiB and flushes 2,889 -> 27. Current focused controls pass: 40 pages use 5 writes and zero reads; 20 creates use 43 per-op writes or 9 inside one running transaction. This lane adds no implementation and claims no new boot evidence. |
| FIXED / SOURCE | B3765-ext4-dax-extension-cleanup | DAX extension durable EOF and completed-prefix finalization; KI-1265 | Source `49f44b3`. DAX allocation is KEEP_SIZE-only. One finalizer delegates durable-prefix publication, failed-tail retirement and orphan removal to the existing truncate/orphan owners. The RED control observed EOF 2048 before repair; full, partial and injected-failure recovery controls pass, as do 621 ext4 library cases, 17 related image cases, both target checks and both debug-all builds. No boot or runtime DAX qualification claimed. |
| FIXED / MERGED | B3764-vfs-hosted-cleanup-drain | VFS hosted deferred-cleanup qualification; KI-1256 | Source `012264e07`, merge `9e7db157b`. One explicit quiescence boundary drains the existing file owner before the mount owner and repeats only for callbacks that enqueue more work. Production task-work/fallback workers and asynchronous Drop remain unchanged. Nine affected targets pass 59/59 serialized and parallel; a fixed-point callback control, five scheduler task-work tests, all VFS test builds, 182 hosted crates, debug-all and both target checks pass. |
| FIXED / MERGED | B3763-ext4-delalloc-st-blocks | Resident and delayed-allocation `st_blocks`; KI-1260/KI-1261 | Merge `b2073fd5a`. Regular-file stat reports persistent `i_blocks` plus the canonical delayed reservation. Conversion publishes changed inode blocks before removing that reservation; no size-derived fallback, second cache or per-block lock. Focused accounting/writeback/quota controls, 618 ext4 library tests, 182 hosted crates and both target checks pass. |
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
| PARTIAL / FOCUSED-PASS | B3758-frame-store-registry-lifetime, B3763-ext4-delalloc-st-blocks | One inode incarnation and data cache | Counted InodeHold, VFS inode cache, frame_stores keyed by inode+generation, mapping frames | B3757 made superblock publication precede root construction and removed copied root-canonical state. B3758 makes the weak construction-convergence entry end with its canonical mapping and pointer-checks late retirement against a replacement. B3763 makes delayed-allocation conversion publish the changed inode image's `i_blocks` to that resident identity before removing the canonical reservation; regular-file stat reports the persistent count plus that reservation without a size-derived fallback. Continue raw-helper and resident flag/size projection audit; no new inode or data cache |
| MERGED / FOCUSED-PASS | B3669-shared-metadata-rollback | Current metadata through commit and checkpoint | Canonical MetadataEntry.current, running membership and immutable checkpoint versions | Parallel readable byte stores removed; named pressure/reuse/retry controls pass. Broader recovery coverage remains open |
| GAP | UNCLAIMED | Physical allocation and reuse | Disk bitmap authoritative; allocator summaries/PAs advisory; freeing transaction owns pending reuse exclusion | Forget/revoke merged; bounded credit and restart are covered by 757051311. No second allocation bitmap or broad rollback |
| GAP | UNCLAIMED | Namespace + inode + recovery consistency | Prepared directory edits/insertion, current inode fields, canonical orphan owner | Rename/link/unlink/rmdir now use shared publication; qualify remaining directory formats, fault cuts and lifecycle combinations |
| GAP | UNCLAIMED | Xattr values and quota charges | Inode writer → existing xattr mutex → leased advisory caches → current metadata/refcounts; canonical orphan final release | Provisional refs, old-ref retirement, parent publication, quota and cached values need one explicit lifetime contract |
| GAP | UNCLAIMED | Read/write/mmap/DIO coherence | Inode operation exclusion, DIO admission/count, mapping invalidation, page lock, dirty/writeback owners | Join range publication with checked cache/delalloc transitions and original error propagation |
| PARTIAL / QUALIFICATION OPEN | UNCLAIMED | Filesystem error and shutdown policy | Mount error record and existing journal-aborted gate; existing worker/lifecycle persistence | Four focused phase/error-owner controls pass; complete protected-region persistence, panic durability and lifecycle qualification remain open |

Lock graph is a set of operation-specific edges, not a newly invented global filesystem mutex:

- Syscall mount-write admission precedes inode writer exclusion. Namespace operations additionally obey parent/child/rename topology ordering. Generic xattr/ACL mutations must use the same inode writer; low-level hooks must not recursively acquire it.
- Range-changing regular-file operations exclude/drain DIO before mapping invalidation and extent mutation. Writeback uses mapping exclusion without inventing a competing inode lock; mmap/page-mkwrite and raw Mount callers require explicit entry contracts.
- Allocation uses existing group ownership, descriptor ownership and sorted metadata-buffer guards. Orphan publication uses existing orphan ownership and the same prepared-buffer owner. Document actual nested edges per caller, including callbacks and failure cleanup; do not infer safety from lock rank alone.
- Never wait for cache leases, outstanding I/O or journal restart while retaining a lock needed by their completion. Bounded restart must stop the current handle and release/revalidate relevant operation state before committing or reacquiring.
- Short MountState/index spinlocks protect state transitions only; blocking device I/O and teardown run outside them. Verify deferred release under real socket/IRQ/workqueue contexts as well as hosted execution.

## Current inventory reconciliation

Current CSV inventory: 1,009 Oxide hosted entries, 18 ext4 KUnit registrations and 880 fstests candidates. Recorded results are evidence at their recorded revisions, not a current full-suite claim.

| Status | Branch | Group | Ledger IDs | Route |
|---|---|---|---|---|
| FIXED / RECONCILED | B3754-timer-arm-ledger-reconcile | E4-10 scheduler/clockevent dependency | KI-0045 | Duplicate of fixed KI-0036; architecture clockevent owns arm success and retry, with no scheduler armed-state cache |
| FIXED / RECONCILED | B3755-ext4-dconf-eio-reconcile | Historical dconf write EIO | KI-0299 | Canonical frame-store writeback and remount controls detect lost persistence; historical fixing source remains unattributed |
| FIXED / RECONCILED | B3756-ext4-owned-read-reconcile | Historical owned-request boot failure | KI-0309 | Canonical device-owned queue supports concurrent ext4 reads; retired synchronous turnstile shape fails the focused control |
| OPEN | UNCLAIMED | Journal and fsync cost | KI-0303, KI-0365, KI-0994 | After E4-10 and correctness closure; unify running transaction, checkpoint and clean-fsync decisions rather than add batching beside them |
| OPEN | UNCLAIMED | Directory/syscall performance | KI-0033, KI-0035, KI-0039, KI-0993 | Matched attribution before edits; preserve one dentry/inode/metadata owner |
| OPEN | UNCLAIMED | File-description construction | KI-1068 | Remove avoidable allocations without weakening stable File identity or final-release ownership |
| FIXED / SOURCE a8d54f256 | B3858-ext4-global-scan-costs | Global scans and descriptor reads | KI-1092 | Current audit found descriptor-local reads and indexed inode writeback already live; remaining file-LRU count and owner scans now use the canonical PMM LRU and tagged mapping/index with no second registry |

Critical KI-1265 is fixed by B3765 source `49f44b3`. High-severity correctness dependencies outrank all performance rows. A keyword match in the global ledger is not ext4 ownership; reproduce and route the failing boundary first.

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
| PARTIAL | UNCLAIMED | Geometry, checksums, 64-bit, flex/meta groups, sparse super, huge files | Admission/codec/validity owners exist; complete count writers, large geometry and malformed-media bounds need qualification |
| PARTIAL | UNCLAIMED | Direct/indirect/extents, inline files/dirs/symlinks, indexed/casefold dirs | Distinct valid disk formats must remain; share policy, publication and lifetime rather than force one format. Fault/restart coverage incomplete |
| PARTIAL | UNCLAIMED | Full journal modes, barriers, checksums, async commit, nojournal | Current-buffer/revoke/loaded-format owners merged; panic/error-region durability and full feature/media qualification remain |
| PARTIAL | UNCLAIMED | Fast-commit recovery/emission | Recovery scan/apply exists with partial case mappings; native fast-commit emission unmeasured. External-journal admission and ownership are implemented with one registry claim, validated journal identity/geometry, and separate log/home devices. |
| PARTIAL | UNCLAIMED | Xattrs/EA inode, ACL, user/group/project quota, orphan chain/file | Readers and owners exist; operation-level publication/cleanup/accounting and cache coherence remain incomplete |
| PARTIAL | B3765-ext4-dax-extension-cleanup | DIO, polled I/O, DAX, swap, mmap/reclaim | Relevant owners exist. B3765 repairs DAX extension durability through KEEP_SIZE allocation and the existing truncate/orphan recovery boundary; focused full/partial/failure controls and both target checks pass. Prior real x86 SMP2 virtio-pmem `dax=inode` and `dax=always` evidence remains historical. Exact DAX fstests and other DIO/swap/mmap/reclaim qualification remain. |
| FOCUSED PASS / QUALIFICATION OPEN | F1623-ext4-bigalloc-case-parity | BIGALLOC | Writable admission, cluster allocator/accounting, PA claim lifecycle, partial clusters, xattrs, extent metadata, hidden project quota, journal replay and exact eight-block allocator geometries pass independent mke2fs/e2fsck media; broader combinations, large/malformed geometry and both guests remain |
| PARTIAL | F1666-ext4-fsverity-ioctls | Encryption, verity | Encryption is admitted through one common fscrypt owner with ext4/F2FS storage callbacks. F1666 adds one shared fs-verity engine and ext4's encrypted hidden-metadata adapter, orphan-owned enable rollback, immutable publication and verified buffered reads. Independent unencrypted external-media, remount, e2fsck and tamper qualification passes; combined encryption+verity media, software-fscrypt DIO and encrypted extent shifts remain qualification gaps. |
| FOCUSED PASS | B3729-ext4-mmp-owner | Multiple-mount protection | One per-superblock claim and updater own direct record I/O, admission, durable-state updates, takeover failure and revalidated clean release. Mount/remount failures stop the same owner; no timer-walk alias, registry, fallback or second lifecycle state exists. Five direct and one adapted registration mappings pass. |
| FOCUSED PASS | F1666-ext4-fsverity-ioctls | Ioctls | Label, UUID, online tune, swap-boot, forced shutdown, extent-state/cache, journal checkpoint, fscrypt, fileattr, generation, move-extents, FITRIM and fs-verity reach canonical typed owners. Fs-verity preserves Linux admission/usercopy ordering, unsupported-feature behavior, measurement and metadata streams without a filesystem-private ABI path |
| UNCLASSIFIED | UNCLAIMED | Resize, atomic writes and mount-option combinations | Inventory actual user entrypoints and feature/config-dependent Linux behavior; name backend and proof or retain missing status. Do not claim absent merely from a keyword scan |

Coverage inventory is current classification state, not a fresh test run:

| Status | Branch | Inventory | Qualified mapping/results | Outstanding |
|---|---|---|---|---|
| CURRENT INVENTORY | C1612-ext4-mballoc-contracts | 18 ext4 KUnit registrations / 4 objects | 18 recorded pass | Zero unmapped; partial mappings remain explicit and are not full-parameter credit |
| CURRENT INVENTORY | UNCLAIMED | 71 ext4 fstests | 14 recorded paired passes | 57 unrun |
| CURRENT INVENTORY | UNCLAIMED | 809 generic fstests candidates | 20 recorded paired passes | 789 unrun/applicability unclassified |
| CURRENT INVENTORY | B3857-ext4-unlink-final-symlink | 1,009 native entries in CSV | 1,009 recorded pass / 0 ignored at their recorded inputs | C1616 and B3857 remove every environment-gated native case; historical results are not a fresh current-branch whole-suite run and must not be aggregated into branch qualification |
| OPEN | UNCLAIMED | Shared publication syscall probe | Linux host is Btrfs: explicit SKIP77 | Run same probe on actual Linux ext4 and both Oxide guests |

Test economy: first add one fault-sensitive reproduction for each missing contract, then run only the affected harness/cases during implementation. At integrated candidate only, run required cross-subsystem/architecture/media gates once; repeat for changed inputs or specific failures. Do not run the full suite for every edit. Performance target remains Linux parity, with no new ratio claim until measured.

## Latest recorded performance boundary

No matched timing run exists for current merged main `9e7db157b`. The latest B3657 survey predates this merge and contains 16 operation shapes. It records open+close 1.92x, named stat 1.41x, pread4KiB 3.61x, pwrite4KiB 3.17x, nullwritev 6.70x, madvise 3.90x, message pair 3.33x and empty poll 2.97x Linux time. Complete timings: `scratch/B3657-syscall-survey.csv`. No measured 1:1 claim. Descriptor-local reads prove bounded metadata work only.
