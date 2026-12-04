# Ext4 completion plan 2

Current 2026-12-04 at canonical main `e491641f9`, with C1625 candidate `ac7113d7b` containing the shared-publication syscall probe and the current main merge. This file is the single current ext4 execution plan. `scratch/ext4.md` is retained as historical implementation evidence; `scratch/C1583-ext4-cases.csv` owns case mappings, `scratch/C1583-ext4-compatibility.md` owns historical run evidence, and the issue ledger owns defects.

## 1 Baseline

| Status | Branch | Item | Evidence |
|---|---|---|---|
| COMPLETE | B3912-ext4-mount-option-combinations | Current lane | Candidate `a3f256247`; KI-1556 fixed; Linux-shaped defaults, admission, remount and show-options share the canonical live option owner |
| COMPLETE | B3911-ext4-atomic-write-qualification | Prior lane | Merged as `67bd066a9`; candidate `d2014fcdb` provides one queue/VFS/ext4 atomic-write path; KI-1552 fixed |
| COMPLETE | B3906-ext4-resize-qualification | Prior lane | Merged as `018b4d6db`; candidate `4fc406dbb` implements one journal-owned resize engine beneath all three ABI forms; KI-1551 fixed |
| COMPLETE | B3904-ext4-encrypt-verity-qualification | Prior lane | Merged as `9c0fc6769`; all encryption/verity acceptance behaviors pass through existing owners; unfiltered native gate passes 1,520/1,520 with zero ignored |
| COMPLETE | B3903-ext4-bigalloc-qualification | Prior lane | Merged as `a67448e78`; hosted BIGALLOC combinations, malformed/wide media and recovery are green; KI-1522 fixed; identical guest probe wired for final paired boot |
| COMPLETE | B3901-ext4-dax-mmap-qualification | Prior lane | Merged as `bb869f538`; unified hosted/kernel DAX data, MM device-PFN ownership and mutation revocation |
| RECORDED PASS | B3900-ext4-dio-dax-mmap-qualification | Native ext4 gate | 1,512/1,512 pass; zero ignored |
| RECORDED CLEAN | PROGRAM | Direct ext4 ledger | Zero open critical, high, medium, or low rows owned by ext4 after KI-1522 closure |
| RECORDED COMPLETE | C1612-ext4-mballoc-contracts | Current Linux contract registrations | 18/18 mapped; partial parameter mappings retain explicit gaps |
| EXTERNAL RED | PROGRAM | ARM feature/stack gates | KI-1521: three untouched `syscalls::nt_file_name` dead-code warnings block debug-all and the strict ARM link before stack analysis; not an ext4 defect |
| EXTERNAL RED | PROGRAM | Lint ratchet | KI-0027: current `origin/main` and B3901 fail on the same 64 unit/rule keys; B3901 has two fewer findings |
| EXTERNAL RED | PROGRAM | Test-build gate | KI-0019: detached current `origin/main` and B3901 fail in the same two unrelated test crates |
| BLOCKED | PROGRAM | Final runtime | The single concurrent x86_64 and aarch64 SMP=2 qualification run was executed once; both guests hit KI-1564 before either ext4 marker |

Recorded results are evidence at their named revisions, not fresh runs.

## 2 Execution rules

| Status | Branch | Rule | Acceptance |
|---|---|---|---|
| ACTIVE | PROGRAM | Linux shape first | Verify the Linux 7.2-rc4 mechanism and observable contract before design; encode behavior in independent Oxide tests |
| ACTIVE | PROGRAM | One owner | No second mapping, extent, journal, allocation, durability, cache, or lifecycle state |
| ACTIVE | PROGRAM | Reproduce before repair | One fail-capable focused control demonstrates the defect before production edits |
| ACTIVE | PROGRAM | Canonical boundary | Route VFS, MM, block, scheduler, driver, and architecture defects to their owning subsystem |
| ACTIVE | PROGRAM | Storage proof | Changed durable state survives reopen and an independent filesystem check where applicable |
| ACTIVE | PROGRAM | Test economy | Focused cases during development; broader gates once on the coherent candidate |
| ACTIVE | PROGRAM | Boot discipline | No development boots; one concurrent both-architecture boot at final integration |

## 3 Remaining work matrix

| Status | Branch | Priority | Surface | Present state | Required proof |
|---|---|---:|---|---|---|
| COMPLETE | B3901-ext4-dax-mmap-qualification | 1 | DAX fault/write and mmap/reclaim | Candidate `a8db2f211`: one device aperture backs block I/O and DAX; fault, fork, truncate, punch and teardown use one PFN ownership predicate | Candidate committed and KI-1518, KI-1519 and KI-1520 fixed; no boot until final integration |
| FINAL RUN BLOCKED | B3903-ext4-bigalloc-qualification | 2 | BIGALLOC combinations | Candidate `35d48baf1`: hosted combinations, malformed admission, sparse 4 GiB/1 MiB-cluster geometry and replay cuts pass; one guest probe is wired for both architectures | The one final paired run reached neither BIGALLOC marker because KI-1564 fired first; do not repeat the boot until its owner repairs the blocker |
| COMPLETE | B3904-ext4-encrypt-verity-qualification | 3 | Encryption and verity combinations | Combined media, software-DIO fallback, range admission, remount/recovery, key re-add, tamper and independent checks pass without production changes | Candidate `7409558b8`; unfiltered native gate passes 1,520/1,520 with zero ignored; integrate without a development boot |
| COMPLETE | B3906-ext4-resize-qualification | 4 | Resize | All three ioctl forms share canonical live geometry, one journal-backed engine and one resize admission owner; functional and architecture qualification is complete | Candidate `4fc406dbb`; KI-1551 fixed; final program boot remains owned by the §12 integration gate |
| COMPLETE | B3911-ext4-atomic-write-qualification | 5 | Atomic writes | One queue capability and admission owner feeds VFS/statx, syscall policy and ext4's single-request publication path | Merged as `67bd066a9`; candidate `d2014fcdb`; KI-1552 fixed; §8 gates pass without a development boot |
| COMPLETE | B3912-ext4-mount-option-combinations | 6 | Mount-option combinations | Canonical defaults, combinations, rejection, remount and observability are qualified | Candidate `a3f256247`; §9 complete; KI-1556 fixed; no development boot used |
| COMPLETE | C1623-ext4-fstests-coverage | 7 | Ext4 fstests | 14/71 recorded paired pass; 57/57 remaining cases classified applicable with exact workload and harness evidence | Candidate `cae654b5b`; fail-closed generator partitions all 71 cases; exact unrun workloads receive no pass credit; KI-1557 fixed |
| COMPLETE | C1624-generic-fstests-applicability | 8 | Generic fstests applicability | 20/809 recorded paired pass; 788 unrun cases classified applicable subject to prerequisites; 1 explicitly inapplicable | Candidate `0f6be7533`; existing paired cases are the executed applicable cohorts; exact unrun workloads receive no pass credit; KI-1558 fixed |
| IMPLEMENTED / RUNTIME BLOCKED | C1625-ext4-publication-probe | 9 | Shared-publication syscall probe | One glibc binary passes three cases on fresh Linux ext4 plus offline e2fsck and returns SKIP77 on Btrfs; the identical source builds for both Oxide targets | The one final paired run reached neither publication marker because KI-1564 fired during BIGALLOC startup; KI-1563 remains open until both guest results exist |
| COMPLETE / NO CHANGE | B3893-ext4-performance-audit | 10 | Performance | Ext4-owned cached pwrite improved from 8.07x to 4.71x Linux; remaining ratios lack ext4 function attribution | No further optimization is authorized without matched, repeated, uninstrumented attribution to an ext4 owner |
| BLOCKED | PROGRAM | 11 | Final integration | All implementation and inventory lanes are packaged; the one permitted concurrent final run failed before ext4 execution | KI-1564 must be repaired by the scheduler/block owner, then the final paired marker gate can be rerun |

## 4 B3901 acceptance

| Status | Branch | Step | Exit condition |
|---|---|---|---|
| COMPLETE | B3901-ext4-dax-mmap-qualification | Hosted feasibility | Hosted PMM contiguous allocation is the block device and DAX aperture; no shadow bytes or fake mapping owner |
| COMPLETE | B3901-ext4-dax-mmap-qualification | Positive control | Real-image test failed at DAX write with hosted `EIO` before unification, then passed through the canonical path |
| COMPLETE | B3901-ext4-dax-mmap-qualification | DAX data path | Real image covers extending write, direct overwrite and read; five focused DAX extension tests cover completed-prefix and orphan failure cleanup |
| COMPLETE | B3901-ext4-dax-mmap-qualification | Fault path | Production shared read and write-protect handlers install and upgrade the same ext4 PFN without allocating a PMM frame |
| COMPLETE | B3901-ext4-dax-mmap-qualification | Reclaim and mutation | Fault, fork and both zap owners share one device-PFN predicate; real hosted PTEs are revoked before truncate/punch, refcounts remain unchanged, and active-swap writes are rejected |
| COMPLETE | B3901-ext4-dax-mmap-qualification | Durability | Remount observes mapped overwrite and `e2fsck -f -n` accepts the final 16 MiB synthetic image |
| COMPLETE | B3901-ext4-dax-mmap-qualification | Platform boundary | Common DAX logic uses the existing direct-map boundary on hosted and both kernel targets; no platform lifecycle fork remains |
| COMPLETE | B3901-ext4-dax-mmap-qualification | Lane close | Candidate `a8db2f211`; KI-1518, KI-1519 and KI-1520 fixed; DAX image 1/1, DAX unit cohort 5/5, ext4 lib 690/690, VMM 506/506, PMM 319 pass plus 4/4 integration; both target checks pass; x86 feature/frame gates pass and aarch64 strict gates stop only on KI-1521's three external warnings |

## 5 B3903 BIGALLOC acceptance

| Status | Branch | Step | Exit condition |
|---|---|---|---|
| COMPLETE | B3903-ext4-bigalloc-qualification | Contract inventory | Linux 7.2-rc4 requires cluster-aligned collapse/insert ranges and canonical cluster-unit geometry/accounting; the real-image positive control reproduced block-aligned admission before repair |
| COMPLETE | B3903-ext4-bigalloc-qualification | Combination media | 64 MiB stock media combines 64 KiB clusters with checksum seed, flex groups, sparse-super2, orphan file, EA inode and project quota; mutation, reopen, unlink and `e2fsck` pass |
| COMPLETE | B3903-ext4-bigalloc-qualification | Malformed admission | Four real-media cluster-size/group-relation corruptions reject before any write; the healthy sibling remains writable and independently clean |
| COMPLETE | B3903-ext4-bigalloc-qualification | Wide geometry | Sparse 4 GiB media with 1 MiB clusters spans 16 groups at ratio 256; two-cluster accounting survives reopen and `e2fsck` without a device-sized RAM copy |
| COMPLETE | B3903-ext4-bigalloc-qualification | Mutation and recovery | Allocation, partial-cluster punch and truncation each survive journal-publication cuts with exact `i_blocks`, data and independent `e2fsck`; combination media covers xattr/quota release |
| WIRED / FINAL RUN BLOCKED | B3903-ext4-bigalloc-qualification | Guest boundary | `OXIDE_EXT4_BIGALLOC_SMOKE` injects one stock-tool format/mount/misaligned-refusal/aligned-shift/fsck probe into either architecture; the single final paired run hit KI-1564 before its marker |
| COMPLETE | B3903-ext4-bigalloc-qualification | Lane close | Candidate `35d48baf1`; KI-1522 fixed; BIGALLOC image 7/7, allocator geometry 4/4, fsmap 1/1, ext4 lib 690/690 and xtask probe 1/1 pass; both target checks pass with only KI-1521 on ARM |

## 6 B3904 encryption and verity acceptance

| Status | Branch | Step | Exit condition |
|---|---|---|---|
| COMPLETE | B3904-ext4-encrypt-verity-qualification | Contract and owner inventory | Oxide ioctl, buffered-I/O, DIO, range-shift, hidden-metadata and recovery entries converge on the shared fscrypt/fs-verity owners, one VFS crypto slot and one ext4 storage adapter; stale software-DIO and ciphertext-shift assumptions were corrected before production edits |
| COMPLETE | B3904-ext4-encrypt-verity-qualification | Fail-capable controls | Stock-tool `encrypt,verity` media exercises both owners together; software-DIO fallback, range errno, mutation rejection and independent corruption controls can fail at their observable boundaries |
| COMPLETE | B3904-ext4-encrypt-verity-qualification | Combined lifecycle | An encrypted regular file enables verity through the canonical hidden-metadata path; measurement and verified reads survive close, remount and busy key removal/re-add without a second data or inode owner; physical media contains no plaintext and passes `e2fsck` |
| COMPLETE | B3904-ext4-encrypt-verity-qualification | Software-fscrypt DIO | `O_DIRECT` on software-encrypted files falls back to the buffered software-transform owner; an odd-offset write/read remains coherent and encrypted across remount; inline-crypto DIO remains owned by its existing lane |
| COMPLETE | B3904-ext4-encrypt-verity-qualification | Encrypted range shifts | Collapse and insert return `EOPNOTSUPP` before mutation; encrypted zero-range preserves the surrounding plaintext across remount and independent check; verity retains immutable mutation rejection |
| COMPLETE | B3904-ext4-encrypt-verity-qualification | Recovery and rollback | Failure after hidden-tree construction but before valid descriptor publication rolls back to the original mutable file; data, orphan state and independent check survive remount, and a remounted retry publishes a complete verity file that verifies after another remount |
| COMPLETE | B3904-ext4-encrypt-verity-qualification | Tamper and independent checks | Separate data-block and Merkle-tree corruptions return `EIO` at verified read after fresh remounts; untouched controls remain readable and every non-corrupt final image passes `e2fsck` |
| COMPLETE | B3904-ext4-encrypt-verity-qualification | Architecture boundary | Hosted proof uses the production shared policy/storage code; x86_64 debug-all passes and aarch64 reaches only KI-1521's three unrelated `nt_file_name` warnings; no feature-specific guest probe or development boot is required |
| COMPLETE | B3904-ext4-encrypt-verity-qualification | Lane close | Candidate `7409558b8`; fscrypt media 4/4, verity media 2/2, ext4 lib 690/690, unfiltered native gate 1,520/1,520 and hosted isolation 185/185 pass with zero ignored; x86_64 debug-all passes and aarch64 stops only on KI-1521; no development boot |

## 7 B3906 online resize acceptance

| Status | Branch | Step | Exit condition |
|---|---|---|---|
| COMPLETE | B3906-ext4-resize-qualification | Contract and owner inventory | All three ioctls route through typed file commands to the mount resize owner; live superblock metadata owns geometry, metadata buffers own descriptors/bitmaps, and one resize admission owner serializes publication without a geometry cache |
| COMPLETE | B3906-ext4-resize-qualification | ABI and admission | Native encodings and payload layout are pinned; GROUP_EXTEND begins admission before copyin while GROUP_ADD and RESIZE_FS copy first; reserved-GDT corruption, backup-superblock, mounted-error, sparse-super2 and bigalloc ordering is hosted-pinned before mount-write admission |
| COMPLETE | B3906-ext4-resize-qualification | Existing-group extension | One journal publication updates bitmap, descriptor, free count and canonical superblock geometry; remount preserves it, allocation exhausts the old region then enters new blocks, bounds reject shrink/cross-group/device overrun, and the grown image passes independent `e2fsck` |
| COMPLETE | B3906-ext4-resize-qualification | New groups | Legacy-record and automatic extend-then-add paths share one publisher for complete/partial metadata and live geometry; block and inode allocation immediately consume the new group, and both ioctls reach that owner |
| COMPLETE | B3906-ext4-resize-qualification | Descriptor layouts | Reserved-GDT conversion updates resize-inode ownership and reserved counts; meta-bg places descriptor primaries/backups at metagroup positions; flex-bg/sparse-super/64-bit layouts pass boundary media checks |
| COMPLETE | B3906-ext4-resize-qualification | Backup propagation | Existing-group and new-group publications update required backup superblock/GDT bytes and checksums in the same journal-owned mutation; sparse non-backup groups remain untouched |
| COMPLETE | B3906-ext4-resize-qualification | Recovery and concurrency | Early/middle/late preparation failures retain old geometry across reopen, concurrent legacy adds admit one publisher, and a cut after durable journal publish replays the first growth step before a retry converges on the requested target |
| COMPLETE | B3906-ext4-resize-qualification | Independent media | Resize-inode conversion, meta-bg boundary growth, partial/full groups, replay/retry and namespace creation from newly added inode space survive reopen and pass the independent checker |
| COMPLETE | B3906-ext4-resize-qualification | Architecture boundary | Shared hosted storage code and thin ioctl wiring compile for x86_64 and aarch64 kernel targets; no development boot was used |
| COMPLETE | B3906-ext4-resize-qualification | Lane close | Candidate `4fc406dbb`; KI-1551 fixed; resize owner 10/10, media 8/8 and ext4 lib 703/703 pass with zero ignored; all integration targets compile; x86_64 and aarch64 target checks pass with only KI-1521's three external ARM warnings; no development boot |

## 8 B3911 atomic-write acceptance

| Status | Branch | Step | Exit condition |
|---|---|---|---|
| COMPLETE | B3911-ext4-atomic-write-qualification | Contract and owner inventory | Linux 7.2-rc4 maps one-segment generic validation, ext4 block/cluster units, contiguous extent preparation, one atomic bio and one conversion transaction onto existing Oxide VFS, allocation, journal and block owners |
| COMPLETE | B3911-ext4-atomic-write-qualification | Capability advertisement | One queue tuple feeds ext4 mount geometry, `FMODE_CAN_ATOMIC_WRITE` and request-gated statx; queue-disabled media reports known-zero fields and rejects the operation |
| COMPLETE | B3911-ext4-atomic-write-qualification | ABI and admission | `RWF_ATOMIC`, statx layout, direct-I/O, power-of-two range/alignment, one-iovec maximum, queue boundary and Linux errno ordering are pinned by hosted policy and media tests |
| COMPLETE | B3911-ext4-atomic-write-qualification | Atomic publication | The ext4 owner prepares holes through canonical fallocate, requires one contiguous mapping, submits exactly one atomic request, and converts every unwritten run plus EOF in one journal transaction; injected device error retains the complete old range |
| COMPLETE | B3911-ext4-atomic-write-qualification | Concurrency | Thirty-two overlapping atomic/ordinary rounds serialize through the inode and mapping owners with no mixed result; no global atomic lock was introduced |
| COMPLETE | B3911-ext4-atomic-write-qualification | Durability and recovery | Synchronized overwrite/allocation reopens with complete new data; a power cut after the atomic device completion but before conversion/EOF publication reopens at the old logical state |
| COMPLETE | B3911-ext4-atomic-write-qualification | Independent media | Stock `mke2fs` BIGALLOC media publishes one cluster in one atomic request, reopens byte-exact and passes `e2fsck`; the same media under a queue-disabled device reports zero capability; device-error and power-cut images also pass `e2fsck` |
| COMPLETE | B3911-ext4-atomic-write-qualification | Architecture boundary | x86_64 and aarch64 kernel target checks pass; ARM reports only KI-1521's three pre-existing `nt_file_name` warnings; no development boot was used |
| COMPLETE | B3911-ext4-atomic-write-qualification | Lane close | Candidate `d2014fcdb`; KI-1552 fixed; atomic media 8/8, block atomic 5/5, RWF 10/10, statx 11/11 and ext4 lib 703/703 pass with zero ignored; every ext4 integration target compiles and both kernel targets pass |

## 9 B3912 mount-option combination acceptance

| Status | Branch | Step | Exit condition |
|---|---|---|---|
| COMPLETE | B3912-ext4-mount-option-combinations | Contract and owner inventory | Linux 7.2-rc4 parser/default/show/remount paths mapped before repair; live `Ext4SbOpts` remains the sole policy owner and immutable baseline metadata only drives rendering |
| COMPLETE | B3912-ext4-mount-option-combinations | Parser and defaults | Full on-disk default mask, reserved UID/GID, capability-selected data mode, async-checksum implication, DAX default/explicit distinction and live show-options output are pinned |
| COMPLETE | B3912-ext4-mount-option-combinations | Supported combinations | Matrix covers data, barrier, commit, allocation, discard, errors, DAX and lazy-init together; existing quota and operational-effect suites remain green |
| COMPLETE | B3912-ext4-mount-option-combinations | Conflict and errno ordering | No-journal journal-only options reject before media mutation; live DAX, nombcache and delalloc-invalid remount changes return `EINVAL` without partial publication |
| COMPLETE | B3912-ext4-mount-option-combinations | Remount transitions | RW/RO option changes publish one snapshot; 32 concurrent paired remount rounds produce no mixed state; rejected multi-option remounts retain the prior snapshot |
| COMPLETE | B3912-ext4-mount-option-combinations | Data and journal behavior | Journal/no-journal admission, journal-format remount, journal-mode media, mount-option effects and fsync durability suites pass through existing owners |
| COMPLETE | B3912-ext4-mount-option-combinations | Independent media | Combined mutation survives RW/RO, reopen and byte-exact readback; bundled stock-tool media passes independent `e2fsck`; rejected no-journal combinations leave bytes unchanged |
| COMPLETE | B3912-ext4-mount-option-combinations | Architecture boundary | x86_64 and aarch64 target checks pass; ARM reports only KI-1521's three external warnings; no development boot used |
| COMPLETE | B3912-ext4-mount-option-combinations | Lane close | Candidate `a3f256247`; matrix 5/5, mount-option units 86/86, ext4 lib 710/710 and complete serial native gate pass with zero ignored; both targets pass; KI-1556 fixed |

## 10 Coverage batches

| Status | Branch | Order | Batch | Selection rule |
|---|---|---:|---|---|
| COMPLETE | C1623-ext4-fstests-coverage | 1 | Ext4 feature-specific | 17 unrun cases classified applicable; exact device, tool and geometry prerequisites recorded |
| COMPLETE | C1623-ext4-fstests-coverage | 2 | Journal and recovery | 17 unrun cases classified applicable; exact workload remains distinct from native owner evidence |
| COMPLETE | C1623-ext4-fstests-coverage | 3 | Namespace and metadata | 13 unrun cases classified applicable; quota, external-journal, loop and large-directory prerequisites recorded |
| COMPLETE | C1623-ext4-fstests-coverage | 4 | Data and mapping | 10 unrun cases classified applicable; MOVE_EXT, fio and large-device prerequisites recorded |
| COMPLETE | C1624-generic-fstests-applicability | 5 | Generic applicability | Fail-closed 809-case inventory records filesystem/VFS, device/geometry, guest-tool/account and filesystem-selection prerequisite classes |

Each batch records matched inputs, Linux result, Oxide result, applicability, failure owner, independent media result, and unverified cases.

## 11 Closed boundaries

| Status | Branch | Boundary | Rule |
|---|---|---|---|
| CLOSED | PROGRAM | Batch sync/drop, JBD2 checksums/revokes/replay, fast commit and journal modes | Reopen only with new failing evidence |
| CLOSED | PROGRAM | Htree creation/split/growth, indexed iteration and casefold | Reopen only with new failing evidence |
| CLOSED | PROGRAM | Multiblock allocation, preallocation, unwritten extents and fallocate ranges | Reopen only with new failing evidence |
| CLOSED | PROGRAM | Backup superblocks, ACLs, quotas, orphan lifecycle, MMP and external journals | Reopen only with new failing evidence |
| CLOSED | PROGRAM | DIO/cache coherence and polled-write/swap lifetime | Reopen only with new failing evidence |
| CLOSED | PROGRAM | Fscrypt, fs-verity base lifecycle, move-extents, FITRIM and control ioctls | Combination qualification remains in §3; do not build parallel implementations |
| CLOSED | PROGRAM | Ignored native inventory and current KUnit mapping | Partial parameter coverage remains explicit; no stale unmapped count |

## 12 Completion gate

| Status | Branch | Gate | Required result |
|---|---|---|---|
| OPEN | PROGRAM | Correctness | No reproducible blocker, critical, or high ext4 defect; every discovered gap has one ledger owner |
| COMPLETE | PROGRAM | Feature surface | Priorities 1-6 implemented or explicitly proven compatible through fail-capable qualification |
| COMPLETE | C1624-generic-fstests-applicability | Compatibility | All 57 ext4 fstests classified with evidence; 789 generic candidates classified; 20 paired generic cases remain the executed applicable cohorts |
| OPEN | PROGRAM | Native verification | Complete ext4 native gate passes with zero ignored and positive controls retained |
| COMPLETE | C1625-ext4-publication-probe | Architecture | The one Rust/glibc publication source compiles for Linux, x86_64 Oxide and aarch64 Oxide; unrelated runtime failure is owned by KI-1564 |
| COMPLETE / NO CHANGE | B3893-ext4-performance-audit | Performance | No ext4 optimization claim was made without matched function attribution and repeated uninstrumented measurements |
| FAILED / BLOCKED | PROGRAM | Runtime | The single concurrent x86_64 and aarch64 SMP=2 run reached neither `EXT4_BIGALLOC_GUEST_PASS` nor `filesystem_publication: PASS`: both reported scheduling while atomic, and ARM then exhausted its guarded stack (KI-1564) |
