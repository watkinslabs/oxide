# ext4 compatibility

Historical Linux comparison revision `4f069ab1ec243e6b60dc438772905855c60774e8`. Filesystem test suite revision `d07dca72d2455f4ba8c660ad4c008541ccccb707`. Current KUnit inventory and expected behavior come only from the mandatory local Linux 7.2-rc4 reference; the unavailable historical comparison no longer contributes registrations.

## Verified coverage through B3658

| Population | Inventory | Oxide evidence | Failures / incomplete | Ignored or pending |
|---|---:|---:|---:|---|
| Linux ext4 KUnit registrations | 18 across 4 objects | 6 ported, 10 adapted, 2 partial | 0 in the mapped hosted cases | 0 unmapped |
| ext4-specific fstests | 71 | 14 paired passes | 0 in attempted set | 57 classified applicable; exact workloads unrun |
| Generic fstests candidates | 809 | 20 paired passes | 0 in attempted set | 788 classified applicable subject to prerequisites; 1 explicitly inapplicable to ext4 |
| C1586 additional named hosted cases | 7 | 7 | 0 | 2 direct, 3 adapted, 2 partial |
| C1585 additional named hosted case | 1 | 1 | 0 | 13 geometry vectors, 3 failed before repair |
| C1583 hosted ext4 cases | 974 | 965 | 0 | 9 ignored |

Thirty-four unchanged fstests were attempted on both guest kernels. Linux passed all thirty-four. Oxide has now passed all thirty-four on x86, with zero skips. Fourteen are ext4-specific; the other twenty are generic. C1623 classifies every remaining ext4-specific case as applicable without awarding pass credit: 17 feature-specific, 17 journal/recovery, 13 namespace/metadata and 10 data/mapping exact workloads remain unrun. Twenty-nine require paired-harness tools, devices or geometry absent from the recorded fixture; 28 have no additional recorded prerequisite. C1624 classifies all 789 unrun generic candidates from their pinned script contracts: 788 are applicable subject to their recorded runtime prerequisites, and generic/740 is inapplicable because its script explicitly excludes ext4. Exact unrun generic workloads receive no pass credit; the existing 20 paired passes remain the executed applicable cohorts. C1614 added ext4/023, /049 and /271; C1615 qualified ext4/058 from merged main with candidate SHA-256 `ff88be7ebe2019c9fc2f1a0f158d6508026b436e81ea000dcafd988261e66519` and clean offline e2fsck. Evidence is retained under `/home/nd/oxide/ext4-evidence/C1615/058`. Linux KUnit provided the source inputs and expectations. Its native runner has no result in this comparison. The hosted suite includes the ports and additional Oxide regressions. Adding these populations would double-count coverage. The earlier C1589 x86 release kernel SHA-256 was `4d69ba30812ed5d3775ef0b5e33e4f230075abdcebf722385f7923ed92c9282f`.

[Case-by-case matrix including the nine ignored tests](C1583-ext4-cases.csv) · [Matrix generator](../tools/conformance/ext4-matrix.py)

## C1625 shared-publication probe

The single `filesystem_publication` glibc probe replaces the former Python implementation and is built from one source for Linux, x86_64 Oxide and aarch64 Oxide. A fresh 64 MiB Linux ext4 filesystem passed append/fsync/replacement with a retained descriptor, eight generations of four concurrent user-xattr writers, and cross-directory file/directory `RENAME_EXCHANGE`; post-run `e2fsck -f -n` passed. The same binary returns SKIP77 on a Btrfs directory. Final guest injection orders its marker after the existing BIGALLOC service when both are enabled; the paired program target requires `EXT4_BIGALLOC_GUEST_PASS` before `filesystem_publication: PASS` on each architecture.

The single permitted concurrent x86_64/aarch64 SMP=2 final run was executed once from C1625 candidate `bdae3707e`, based on canonical main `10de65220`; C1625 subsequently merged main `e491641f9` as `ac7113d7b` without another boot. Neither architecture reached either ext4 marker. The x86 service started at 6.250 seconds and reported scheduling while atomic at 6.677 seconds; ARM started at 43.344 seconds, reported the same defect at 47.375 seconds, and then exhausted task slot 74's guarded stack while recursively logging through block completion, pstore, fbcon and allocation. KI-1564 owns that scheduler/block failure. KI-1563 remains open because this run supplies no publication-probe pass or fail result on either guest; no ext4 behavior is inferred from a failure before the probe.

Merged baseline `8314fc099` contains candidate `bf5cee9ce`. Its final integration selection passed 1,080 ext4 cases with nine ignored and 1,967 VFS cases with one ignored. These totals include native regressions and do not increase upstream registration coverage. Both architecture service probes completed with status zero. Final matched ext4/039, generic/471 and generic/755 runs passed on both kernels: Linux 4/0/2 seconds, Oxide 8/4/2 seconds. Whole-second precision cannot support a ratio for the zero-duration control. Evidence: `/home/nd/ai/ext4-current/{final-native-summary.json,merge-kernels.sha256,merge-paired-linux.log,merge-paired-oxide.log}`.

KI-1011 repair `c8c8dcd17` rejects public preallocation on indirect-format files before growth or allocation. Focused controls cover both allocation modes, unchanged size/block pointers/free space, buffered direct/indirect writes under delalloc and nodelalloc, and inline conversion. Internal DAX preparation retains initialized indirect allocation. F1650 separately qualifies real x86 SMP2 DAX runtime; these native cases do not receive that credit.

KI-1012 repair `6f65dbf44` routes syscall rmdir through `rmdir_with_victim`, rename through `rename_over`, and getdents through the shared-lock admission in `readdir_dots`. Cross-parent rename retains superblock topology and ancestry-ordered parent locks through dcache publication. All 25 focused tmpfs/ext4/locking cases passed. The unchanged [descriptor probe](../tools/conformance/vfs-dead-directory.py) passed all 22 observations on Linux and both Oxide architectures; the old x86 kernel failed four raw getdents observations. Evidence: external `B3659-{linux,x86,arm}-directory-contract.json`, baseline log, kernel hashes and both build logs. Overlay internal upper/workdir raw mutations still bypass this owner (KI-1013); ARM open-flag decoding (KI-1014) and stalled desktop shutdown (KI-1015) remain open.

KI-1014 repair `b9767d05a` replaces competing syscall/VFS flag values with one architecture-native owner, including handle decoding and fcntl status changes. The unchanged [open-flag probe](../tools/conformance/open-flags.py) passed 14 observations on Linux x86 and each Oxide architecture. Old ARM failed nine: directory type checks, large-file reporting, tmpfiles, direct open and setting direct I/O. No Linux ARM control ran in this batch. The 29 focused native cases and both release builds passed; external `B3660-*` evidence records source artifacts and runtime outputs. Shutdown and overlay ownership defects remain open.

B3661 production `9f5b70c54` resolves shutdown worker starvation and copied-sighand reset. Each architecture passed the nine worker/user observations and all five existing UMH boot probes. Both reached device shutdown and their QEMU processes exited zero; x86 logged `power_s5`. ARM still warned about missing secondary stop acknowledgement (KI-1021). Focused native controls total 96 across the changed signal, wait/exit, procfs and helper contracts; these do not add upstream ext4 coverage. The current GTK console-selection discrepancy is KI-1019.

| Post-shutdown volume | Journal | e2fsck -fn | Retained state |
|---|---|---:|---|
| x86 root | Yes | 4 | Zero-link sssd inode91092 recorded in orphan file; ORPHAN_PRESENT set, RECOVER clear, filesystem state not clean. Remount recovery-state and final inode lifetime need qualification (KI-1020). |
| x86 home | Yes | 0 | Structural check passes; RECOVER remains set and read-only checker skips journal replay. Final backend deactivation still needs tracing. |
| ARM root | No | 4 | Five allocated zero-link inodes, filesystem state not clean, legacy orphan head zero. |
| ARM home | No | 4 | Multiple allocated zero-link inodes, filesystem state not clean, legacy orphan head zero. |

No host repairs were applied to these observations. Recorded orphan cleanup is distinct from data corruption: compare the read-only transition and retained references with Linux before changing it. External `B3661-final-*` logs, kernel hashes and `B3661-shutdown-superblocks.json` retain the inputs and outcomes. Native worker repair passed 95 selected checks; the newly exposed CLONE_CLEAR_SIGHAND metadata control failed before its separate repair and passed afterward. Linux x86 ran the same two user-signal observations; kernel-worker behavior was verified from the pinned reference and actual Oxide guest probes.

B3662 shutdown lifecycle candidate: the read-only remount now uses a distinct mount transition from freeze/final unmount. A nonempty orphan file retains RECOVER and ORPHAN_PRESENT, reports the qualification failure, and still completes read-only admission. The new regression failed before the repair; it and the empty-orphan/read-write reentry control pass. The existing frozen-orphan snapshot control also passes (three selected cases; no suite rerun). Logs: external `B3662-readonly-{red,focused}.log`. This repairs the marker contract, not the remaining inode/mount lifetime defects KI-1022 through KI-1024. Guest observations follow separately.

B3662 source13f0138dd x86 build passed; actual GTK window rendered GNOME and the single guest powered off through `power_s5` with QEMU exit0. Independent raw header reads after poweroff show root RECOVER retained with ORPHAN_PRESENT (`incompat=0x22c6`, `ro_compat=0x1046b`), correcting the previous clear. Home still retains RECOVER; final reference ownership remains open. No repeat full checker or native suite was run. Inputs: `B3662-x86-visible.png`, serial `x86_64-20261130-035448.log`, `B3662-x86-shutdown-superblocks.json`. ARM build was interrupted by SIGTERM before a new ELF existed (KI-1025); incremental resume is traced, and no stale artifact is counted.

## B3663 lifecycle reconciliation

Source `b1d3b6d2c` replaces implicit Arc/count conventions with counted `InodeHold` acquisition and transfer through filesystem producers, roots, device factories, dentry publication and cached unlink. Final release uses the per-inode state gate; cache/writeback retirement checks allocation identity. Generic file mappings retain their original File. MM retires removed mappings after write, PTE and TLB work. The dead mount clone constructor, second clone representation and replay branch are removed.

Focused native evidence:24 pass (12 VFS,4 ext4,1 F2FS,3 MM retirement,1 overlay copy-up,2 mapped-file,1 console-alias). Count transfer, uncounted observers and all three MM release-context controls failed before their repairs. The initial console filter executed0 tests and was not counted; the real production helper was made host-compilable and its corrected single case passed. All affected provider fixtures typecheck; no full test suite executed. Both architecture target checks and final release builds pass. Kernel hashes: external `B3663-final-kernels.sha256`.

The unchanged three-observation userspace probe passes on isolated Linux x86 and both Oxide guests: anonymous dentry/I/O, writable File retention after fd close, and a real untouched-page fault after unlink/close/lazy detach/partial unmap. This adds no upstream registrations. Actual x86 GTK displayed Nautilus at root and usr; repeat navigation returned0 and x86 completed power_s5/QEMU0. ARM native GPU renders GNOME, while the default GTK window still displays firmware text (KI-1019); native rendering is not user-visible desktop qualification. ARM completed device shutdown; the long desktop run ended143 and is not counted as clean poweroff. A shutdown-only traced run of the unchanged kernel exited0 with no host SIGTERM; no lifecycle probes were rerun. Native screenshot after the later frontend-key attempt does not qualify ARM Nautilus.

The completeness audit found four device mmap routes outside the generic bridge still omit original File lifetime (KI-1033: native dumb DRM, io_uring, PCI BAR, fbdev). Next repair is one VMA-level vm_file owner across all strategies and fault snapshots, not separate driver pins. io_uring replaceable ring frames and GEM in-flight objects require their own exact payload leases (KI-1034/KI-1035). Concurrent anonymous directory alias uniqueness remains KI-1029. These findings remain open; no overall filesystem maturity or performance parity claim.

Post-shutdown independent reader: x86 root checker0, RECOVER0/ORPHAN_PRESENT0 (the earlier recorded root orphan is gone); x86 home checker0 but RECOVER1 and skipped journal replay, so final deactivation remains KI-1037. ARM nojournal root/home checker4; home repeats exactly the31 old deleted-zero-dtime findings, root shows old5 plus89642. Intermediate B3662 boots were not checked, so the additional inode cannot be assigned to B3663 from these snapshots alone (KI-1036). No host repair or disk copy was applied. The additional single nojournal last-close control passed.

The next kernel lifecycle priority is KI-1038: normal/fatal process exit queues last-user MM teardown in kernel builds but not hosted builds, then notifies/reaps before final mapped File release. Reclaimer wake exists; no lost-wake evidence. Align the sleepable exit boundary and native/production policy before assuming parent wait implies filesystem resources are gone. This is a source-proven ordering divergence, not an established attribution of ARM89642.

## Coverage inventory

Registrations include parameterized and config-conditional tests. The count describes the upstream source inventory. A port needs its own result and a control capable of failing. Black-box guest tests and hosted ports have separate evidence.

| Status | Branch | Test area | Upstream registrations | Evidence |
|---|---|---|---:|---|
| Focused pass | C1611 | inode | 1 | The full 16-vector extra-timestamp decode family maps to the independent disk-field round-trip control. |
| Focused pass | C1612 | mballoc | 7 | Allocation/free publication uses real-media bitmap and counter checks; buddy generation and mutation map to canonical bitmap summaries, exact invalidation/rebuild and a packed independent oracle. The slow cost case asserts no timing threshold, so only its repeated-mutation correctness is credited. |
| Focused pass | B3658 | extents | 3 | All three parameter families map to independent real-image conversion controls; two mappings remain partial where Oxide has no second extent-status cache. |
| Focused pass | C1608 | hash | 7 | Vectors, seed, invalid algorithm, keyless SipHash, signedness and casefold behavior all map to independent controls. |

Four upstream objects, 18 case registrations. Guest suite inventory contains 71 ext4-specific and 809 generic numbered tests. Applicability and prerequisites must be evaluated per test. A skip remains outside the pass count.

### Extent conversion and tree cases

The local 7.2-rc4 reference registers three parameter families under the name `test_split_convert`. They contain 12, 6 and 12 vectors respectively. Each family counts once in the registration total.

The image tests use 1 KiB blocks, logical blocks 10–12 and physical blocks 100–102. They exhaust real bitmap space with an occupied inline root to force a split allocation. The first family verifies all 12 geometries and data vectors. The second verifies all six through ZERO_RANGE. The third verifies nine through completed direct I/O or writeback. Three non-endio vectors require a per-superblock zeroout limit of zero. Oxide uses a fixed 32 KiB maximum, and its block map has no separately observable extent-status tree. Both high-level registrations therefore have partial coverage.

On the full image, the original conversion returned ENOSPC. The repaired conversion checks the old map and EOF, preserves the requested data and zeroes the remainder required by the original extent state. Tests verify every physical byte against the zero or `X` vector, retain preallocation past EOF, and exercise an external leaf, metadata EIO and an actual project quota. A failed metadata write retains the entire original data extent. The encoded-address, written/unwritten length and merge-predicate cases use the pinned values directly. The case CSV records test names and omissions for each mapped registration.

The full-image cleanup cases also verify that failed allocation across a preexisting mapping returns all newly reserved blocks and that truncating a two-leaf index returns 20 data blocks and both leaf blocks. A bridging insertion now collapses the single leaf back into the inode when four extents fit. The image checks both parent keys, each extent, the released leaf, i_blocks and rollback on an inode-write or bitmap-free error. A failed fallback data write preserves the original split errno and unwritten mapping. The new hosted runs contain 25 extent tests, one VFS preallocation test and one quota test. Registration counts include partial mappings, and separate data-integrity controls do not increase the upstream inventory.

| Remaining extent registrations | Observable contract still to verify |
|---|---|
| Root search, multilevel navigation, extent precaching, hole/last-leaf queries, FIEMAP and ES cache | The block lookup API returns physical mappings or a hole. The Linux cases also inspect the nearest path, cached holes and delayed ranges, index traversal, FIEMAP cache flags and xattr extents. |
| Leaf split, index split | Check the exact parent keys, leaf partition sizes and metadata block counts after the specified insertion sequence. Oxide currently splits overflowing record vectors at their midpoint. |
| Partial-cluster removal, implied-cluster allocation, cluster mapping | Admitted BIGALLOC media covers implied mapping and partial-cluster retention/release. Exact eight-block allocator parameters pass; both-guest qualification remains. |
| Abutting-neighbor conversion | Transfer just the written edge to its initialized neighbor. The upstream case also disables small-range zeroout through the superblock setting. |
| Extent shift | Check overlap rejection and logical-overflow rejection at the raw directional-shift entry. Successful user-visible shifts have separate coverage. |
| Extent swap | Atomically exchange both inodes’ physical subranges and set the donor unwritten state. |
| Extent transaction credits, fast-commit replay | Compare indexed insertion credit estimates and replay of extent changes in the fast-commit log. |

### Selecting the next guest cases

The case CSV now includes the upstream group tags and directly invoked prerequisite helpers for all 880 numbered guest tests. Among unrun ext4-specific cases, 34 of 65 carry the upstream quick tag and 46 directly call the scratch-device requirement. Among unrun generic cases, 646 of 805 carry the quick tag and 303 directly call the scratch-device requirement. These categories overlap. Use them to select batches with a shared fixture. Conditional checks, helper arguments and dependencies inside imported functions still need inspection before classifying a test as applicable or unsupported.

## Reproducible runs

Generate the case-by-case TSV with `python3 tools/conformance/ext4-kunit-inventory.py /path/to/linux/fs/ext4`. Against Linux 7.2-rc4, the authoritative CSV records 6 ported mappings, 10 adapted mappings, 2 partial mappings and zero unmapped registrations. Partial credit remains explicit and can overlap broader hosted coverage.

Run `cargo test --no-fail-fast -p ext4 --features hosted -- --test-threads=2` with TMPDIR on a filesystem large enough for the boot-image fixtures. The final ext4 hosted suite passed 965 tests with nine ignored.

The paired guest runner uses a pinned fstests checkout, one prepared guest root, fresh disk copies, identical named cases and independent guest results. See the usage in `tools/conformance/fstests/prepare.sh` and `run.sh`. The initial Fedora Linux comparison passed ext4/001, generic/360 and generic/423. After mount source discovery was fixed, the first Oxide comparison ran all three and failed all three. It exposed unwritten-extent and bitmap errors, unreclaimed short symlinks, procfs truncating-open behavior and missing inode timestamps.

C1589 ran ext4/026, ext4/039 and ext4/042 in that order using identical fresh filesystem copies, Fedora Linux 6.19.14-108 and the same Oxide x86 ELF recorded above. Both completed the upstream xUnit report. Linux passed all three. Oxide failed all three.

| Upstream case | First observed divergence on Oxide |
|---|---|
| ext4/026 | The shell could not launch setfattr with the 4,096-byte value. It reported 26 argument-list-too-long failures across the case, and subsequent reads found missing attributes (KI-0956). |
| ext4/039 | The first chattr +j returned Operation not supported before journal-mode switching could proceed (KI-0957). |
| ext4/042 | Mounting the scratch device with minixdf failed before either statfs assertion ran (KI-0958). |

B3637 reran unchanged ext4/042 with the B3636 exec change on an x86 ELF with SHA-256 `f04fef18548f4f9b125c47deeb42ff45fc335c1990d2433f155003506f49af6b`. Both guests passed. Both returned 131072 total blocks in MINIX mode and 124725 in BSD mode. The same image had 124687 free blocks immediately after format. A separate production statfs test on the journaled 1 KiB fixture returned 2048 instead of 940 before B3637 and passed afterward, including both option orders and unchanged free/available counts.

The corrected x86 guest passed all three original cases with their post-test filesystem checks. The partial-page ZERO_RANGE case originally returned 128 stale bytes through the page cache after the underlying filesystem had zeroed the range. The additional Linux reference pair ext4/043 and ext4/044 verifies seconds and nanoseconds on 128-byte and 256-byte inode formats.

The Oxide timestamp pair passed ext4/043. The first ext4/044 run failed on filesystem I/O before timestamp assertions. Retained images showed zeroed root-directory and journal blocks. A control with lazy inode-table initialization disabled on the previous filesystem preserved the newly formatted filesystem. Additional controls showed an extent flag on a newly allocated legacy-format inode and a missing ext3 mount type. KI-0949 through KI-0951 track those mechanisms.

The B3636/B3637 guest passed the four long-argument exec probes at 4,095, 4,096, 8,000 and 65,536 bytes, including the terminating NUL. With exec repaired, ext4/026 reaches setxattr and still fails. Six 4,096-byte writes returned ENOSPC while the larger values were retrievable, and the read-only filesystem check reported an inode accounting discrepancy. B3640 repaired EA-inode placement and reference accounting. The unchanged case passed in three seconds, and an independent read-only e2fsck accepted the final disk. The CSV retains the initial and repaired paired outcomes in execution order.

## Verified cross-kernel cases

Both x86 kernels passed ext4/001 (zero range), generic/360 (long symlink), generic/423 (statx), ext4/043 and ext4/044 (inode timestamp precision), generic/080 (shared mapped write times), and generic/141 (mapped reads at an offset). Seven passed, zero skips on both. Separate paired fixtures use the same upstream tests, goldens and initial disks for each kernel. The shared-write path first failed on Oxide while the mapped-read control passed. After repair both passed, including on the final ext4 ownership build.

On the reformatted device the root-directory, journal-superblock and indirect blocks remained intact through a six-second wait with normal lazy initialization. Linux e2fsck accepted the final Oxide image. File stat, fstat, newfstatat, and statx agreed with mountinfo on the ext3 filesystem and its bind alias (253:16) and on procfs, sysfs and tmpfs mounts.

The ordinary repeated-mount control failed on C1583. The merged B3633 repair now keeps the on-disk mount count and recovery flag consistent through final detach. The offline check passed on both old and repaired images, so the live flag observations are essential. Boot root and internal home mount identities remain open under KI-0945.

B3639 verified the data path for an already-flagged inode on a writeback mount. Its disk staging and replay controls distinguish it from an unflagged neighbour before and after commit.

B3642 switched a live inode between journal and writeback modes on x86. The original C1589 kernel on the same input returned EOPNOTSUPP at the first `chattr +j`. B3642 completed twelve 4-MiB transitions and created `file.4` for the first full-disk write. The guest OOM killer ran, and its watchdog recorded zero context switches for 40 seconds. The run ended before producing xUnit results. Linux completed all 24 transitions. Delayed-allocation overcommit is fixed by 4628f94dd and its bounded 16-case reservation harness passes; KI-0957 retains the required guest rerun.

| B3642 evidence | Observation |
|---|---|
| Guest inputs | fstests script SHA-256 `8673ecea49839eccea5dbe20aac50734b304dac87265488a96d6d7579c557ab6`, candidate x86 ELF `ae3fb61ce11b6d4f50d236fd2b16375a531dc9767e02f955cac20c21eb9ce79a`, previous ELF `4d69ba30812ed5d3775ef0b5e33e4f230075abdcebf722385f7923ed92c9282f`. |
| Boot control | The first candidate boot stopped on a null read in PID 1. The identical ISO and root disk template reached ext4/039 on the next boot. The earlier ELF also reached ext4/039 on this template. |
| On-disk progress | An independent read of the scratch snapshot found three 4,194,304-byte files and the new fourth file. Upstream creates the fourth file only after the twelfth change and sync. |
| File data durability | After live +j on writeback,nodelalloc, mapped writes reached the journal before their home block. Disabling +j checkpointed those bytes and subsequent writes reached home immediately. Additional tests covered committed/uncommitted recovery, queued direct I/O, writable mappings, independent remount, namespace capability, no journal, DAX and error paths. |
| Space admission | On a 1,048,576-byte image, B3639 and B3642 accepted 1,049,600 delayed-allocation bytes. The immediate-allocation control returned ENOSPC at 988,160 bytes on both kernels. |

Raw evidence under `/home/nd/ai/KI-0957/` includes `B3642-fstests/oxide/serial.log`, `B3642-fstests-retry/oxide/serial.log`, `B3642-fstests-retry/scratch-at-watchdog.ls`, `B3642-fstests-old-control/oxide/results/ext4/039.out.bad`, `B3642-live-modes-final.log`, and `space-admission/{baseline,candidate}.log`. The tested production commit was `bba81a224`; `d8bb4c386` adds the mapped-data disk control.

Linux and B3641 both kept the calling process in a renamed directory. Before B3641, the original directory inode remained reachable but getcwd returned ENOENT. With the repaired dentry the raw getcwd return was 27 bytes for `/root/stat-cost/held-after` and 22 bytes for `/root/stat-cost/other` after exchanging directories and returning through the open directory fd. The retained regular fd and the child reached through the new path identified the same inode. The former child name was absent. These checks used identical static guest code on Fedora Linux and Oxide ELF `3f6a59392d2e4a68a452723b6ccdc3d6c8ce29c9b86931609117b08ed55aa8f3`. An additional hosted control verifies that reconnecting a directory to a casefolded filesystem preserves Unicode name lookup for the directory and its children. [Guest control](../tools/conformance/renamed-cwd.c) · [Casefolded alias](../crates/kernel/vfs/tests/casefold.rs)

## Filesystem lifecycle and competing owners

| Operation | Current evidence | Outstanding verification or repair |
|---|---|---|
| Discover and mount a block device | Current x86 guest stat reports root 253:0 and home 253:16, agreeing with mountinfo and /dev/vda and /dev/vdb. Boot and normal mounts use backing-device identity. KI-0945 verified on merged 749e9383d. KI-0946 is fixed in 138416bfe: one VFS registry now owns device, nodev and keyed/single selection; sysfs/cgroup2 use VFS anonymous `s_dev`, not magic constants. | No known device-identity repair remains. |
| Mount an already-mounted device | Shared superblock registry serializes device construction. Fifteen focused tests and the paired detach/reuse guest case passed; aliases retain independent mount identities. | Repeat failure/concurrent teardown with queued and in-flight I/O. |
| Read-only mount, remount and options | Source inspection found a writable default in first-time disk construction. Existing mount parameter gaps are recorded in KI-0094. | Compare disk writes on clean and dirty first-time read-only mounts, then RO/RW transitions, conflicting aliases and rejected options. |
| Allocate, grow, punch and reclaim | Regressions cover unwritten ranges, sparse growth, short symlink eviction, empty extent roots, obsolete extent-tree blocks, independent four-block-cluster mutation/replay/quota, and eight-block allocator geometries. KI-0007 is fixed in ef7f341d0: one allocator returns the actual short result, failed publication uses one aborting unpublished-block rollback owner, and rollback never frees blocks implied by an existing BIGALLOC cluster. The focused allocation/space/quota/extent/orphan set passes 75/75, the fragmented image passes independent e2fsck, and final ARM/x86 smoke reached responsive userspace on the first attempt. KI-0100's PA lifecycle is fixed in d7dbea05c. | No boot-performance benefit follows from the smoke result. Broader performance measurement remains routed separately. |
| Create, link, rename and unlink | Guest checks cover statx, times and symlink cleanup. Hosted tests cover signed and folded hashes. New directory block reuse was repaired on main. | Port directory, namei and orphan registrations. Verify open-unlinked files, rename and orphan recovery across forced restart. |
| Share buffered and mapped data | Reads could see stale bytes after disk zeroing. A read-first shared mapping could admit writes without recording modification time. Corrected paths pass zero-range and both mapped cases. Regular ext4 files attach the inode mapping. F1650 proves real x86 SMP2 `dax=inode` and `dax=always` write/sync/reread and clean offline media. | Exercise truncate, concurrent writers, fsync and independent mappings. The separate fallback for files lacking an inode mapping has no observed double ownership on regular ext4. Exact DAX fstests ext4/030, /031 and /047 remain unrun. |
| File and filesystem sync | Regular-file `ext4_sync_file` drains the inode mapping and calls `Mount::commit_batch_for` with that inode’s dirty generation. `Ext4SuperOps::sync_fs` selects this mount’s dirty frames, starts the batch on the first pass, and waits for checkpoint and the configured barrier on the second. `commit_timer::tick` shares the mount transaction owner. Hosted controls include [file fsync](../crates/kernel/ext4/tests/fsync_commit_image.rs) and [syncfs persistence](../crates/kernel/ext4/tests/batch_syncfs_persists_image.rs). | Compare syscall return, durable bytes and barrier errors on the same device model. Journal throughput remains in KI-0303. |
| Crash recovery | `Mount::open_with_behaviour` enters `recover_journal` before the VFS publishes the mount. B3658 scans to the last verified commit, collects revokes within that prefix, and streams surviving blocks home. A read error in any pass reaches the caller. Replay and live checkpoint use the same barrier before clearing the journal start. [Recovery controls](../crates/kernel/ext4/src/jbd2/replay/tests.rs) | KI-0978 through KI-0980. All 33 JBD2 unit cases and 19 journal image cases passed. The [mount failure and retry control](../crates/kernel/ext4/tests/journal_image/recovery.rs) observed an unchanged log after header-read and home-barrier failures, then recovered the committed file bytes on remount. A paired guest recovery run remains outstanding. |
| Journal format admission and fast-commit recovery | JBD2 admission validates feature words and journal geometry. Full transactions wrap before the reserved logical log. Mount scans its checksummed tails, applies the committed logical records after full replay, then checkpoints the resulting inode, directory, extent and allocation changes together. | KI-0986. A [checksummed device test](../crates/kernel/ext4/tests/journal_image/fast_commit.rs) verifies the final namespace, transferred data, inline bytes, file generation and free-space count. Recovery succeeded after every write cut with a pending full transaction and a torn logical suffix. An offline e2fsck check passed. Fast-commit generation and a paired guest recovery run remain open. |
| Orphan recovery | The VFS binds quotas before `RootfsState::set_sb` invokes the persistent orphan walk. Bare `Mount::open` requests the same walk directly. B3658 uses one per-inode recovery operation for both orphan-file and legacy layouts. Failed release stops mount. A linked orphan’s truncate and record removal share a transaction. [Interrupted-truncate control](../crates/kernel/ext4/tests/orphan_truncate_resume_image.rs) | KI-0984 and C1602. Real-media controls cover linked/unlinked recovery, interrupted truncate, slot/list fault retry, corrupt geometry/tails, read-only/frozen transitions and quota release. All 22 registrations are mapped: two ported, fifteen adapted and five partial. |
| Freeze and thaw | The generic superblock owns writer exclusion. The ext4 callback holds journal admission through ordered data submission, commit, checkpoint and the durable superblock write. A journalled frozen image clears RECOVER, keeps ORPHAN_PRESENT while slots remain and restores both applicable bits before thaw. Read-only freeze issues no writes. Native tests inspect checksummed media, reopen snapshots, inject journal and superblock I/O failures, and check writer admission on failed thaw. [Disk tests](../crates/kernel/ext4/tests/freeze_image.rs) · [Orphan file](../crates/kernel/ext4/tests/orphan_image.rs) | KI-1001 now wires mount metadata admission, namespace syscall mutations, create, O_TMPFILE, truncate/open-truncate and shared fault dispatch to the same superblock. WRITE/PAGEFAULT/FS counts drain separately. Optional atime and inode-table initialization use nonblocking WRITE admission. Native metadata/freezer, staged fault drain and frozen fault dispatch controls pass; removing mount admission makes its regression fail. Guest concurrent snapshot checks and repeated writes through already writable mappings remain unverified. |
| Last unmount and device reuse | Final teardown withdraws the mount, drains background work, completes outstanding quota cleanup, writes data, reaps orphan inodes and releases preallocations before checkpoint and the clean stamp. A failed orphan eviction retains its restart record. Injected block-free and reservation-descriptor read failures kept RECOVER set on the detached medium. A fresh mount completed orphan recovery and restored the free-inode count. [Failure paths](../crates/kernel/ext4/tests/freeze_image.rs) | KI-1003 found real open files never called mntget/mntput although hosted detach tests manually did. Native actual open/detach/dup/final-close failed before repair and now retains the original mount and mutation admission through last close. Namespace destruction also bypassed detach and is now routed through that owner; an open descriptor outside the exiting namespace delays teardown. KI-1022: mmap retains only the inode, losing the File/mount lifetime at fd close; all Linux and NT mapping callers need the same File owner. KI-1023: final inode eviction discards cleanup errors. KI-1024: unlink retention uses Arc count instead of i_count. Qualify detach/munmap and asynchronous I/O before final device reuse. |
| Persistent root, reboot and shutdown | Both persistent guest images reach visible GNOME/Nautilus. Shutdown worker starvation KI-1015 was reproduced and repaired: ignored worker dispositions and canonical procfs identity now prevent the pending-SIGTERM idle loop. Both kernels power off; orphan and backend teardown qualification remains in KI-1020. Live queue counts and saved PID1 stack are retained in external B3661 evidence. | Validate actual completed poweroff and independent root/home checks after repair. Earlier read-only checks skipped journal replay and cannot establish post-recovery corruption. Historical repeated-boot issues KI-0005/KI-0017/KI-0022/KI-0023 still need qualification. |
| Cross-architecture kernel | Current release kernels and service probes pass on both architectures; both rendered GNOME and Nautilus. ARM BSP clockevent initialization and idle final-check repair are merged. B3659 directory probe passes22/22 and B3660 native-open probe14/14 on each architecture. | Worker starvation KI-1015 is fixed; secondary stop acknowledgement KI-1021 remains open. ARM has no paired fstests result. No syscall-performance parity or complete desktop qualification follows from these probes. |

The pinned inventory has 20 unmapped lifecycle KUnit registrations across superblock (12) and fast commit (8); orphan has zero unmapped registrations. All six multiple-mount-protection registrations now have native evidence. Three additional fast-commit registrations have partial native recovery evidence. The generic log (79), shutdown (37) and freeze (8) groups are all unrun. These tags overlap and their prerequisites still need classification. Guest results and native KUnit mappings are tracked separately.

KI-0934 tracks the upstream comparison. KI-0033 tracks lookup performance. Use the case CSV to schedule one owner per previously unrun case with its prerequisites recorded before assigning a second workload.

## Regenerating the evidence table

Run the generator with the pinned Linux ext4 source directory, fstests checkout, complete Cargo test log and one text report per kernel and guest fixture. It reads numbered tests at the pinned fstests commit and rejects duplicate results for the same kernel and case.

```sh
python3 tools/conformance/ext4-matrix.py "$LINUX_EXT4" "$FSTESTS" "$HOSTED_LOG" "$REPORTS"/*-result.log --additional-hosted "$BOUNDS_LOG" --additional-hosted "$ZONE_LOG" --additional-hosted "$REFERENCE_LOG" --additional-hosted "$EXTENT_CASES_LOG" --additional-hosted "$EXTENT_QUOTA_LOG" --additional-hosted "$EXTENT_FALLOC_LOG" --paired-retest B3637 "$LINUX_RETEST" "$OXIDE_RETEST" --paired-retest B3640 "$LINUX_026" "$OXIDE_026" --paired-retest B3642 "$LINUX_039" "$OXIDE_039" > scratch/C1583-ext4-cases.csv
```

## Measured performance

The current merged kernel was compared with Linux across 16 syscall workload shapes in [B3656 paired syscall survey](B3656-syscall-survey.md). The paired runs include raw batch timings, kernel and fixture hashes, and explicit coverage limits.

The B3657 working candidate repeated the 16 operations on x86 KVM. Its [candidate timings](B3657-syscall-survey.csv) and [upstream MM, ARM and desktop results](B3657-mprotect-investigation.md) are separate from the merged baseline.

The 2026-11-29 x86-64 baseline used the same sealed Fedora ext4 image and workload binary in sequential four-vCPU, four-GiB Q35/KVM guests pinned to host CPUs 2–5. Linux ran Fedora 6.19.14-108. Oxide ran the B3631 ext4 repair at `a04052ec3`. Both completed 60/60 trials. Each worker warmed the pathname with 100 successful operations, then ran 10,000 timed operations per trial. Each row gives the median aggregate operations per second over five trials, with the minimum and maximum in parentheses. “Open” includes close, and “stat” uses newfstatat. The ratio divides the Linux median by the Oxide median. These measurements predate the C1583 changes. [Inputs, hashes and reproduction](C1582-desktop-vfs-baseline.md)

| Operation | Files | Workers | Linux ops/s (range) | Oxide ops/s (range) | Linux / Oxide |
|---|---|---:|---:|---:|---:|
| open | same | 1 | 1,337,165 (1,240,328–2,144,170) | 366,660 (365,071–376,117) | 3.65× |
| open | same | 2 | 2,075,202 (1,523,050–2,320,509) | 459,932 (445,114–465,533) | 4.51× |
| open | same | 4 | 2,495,428 (1,986,553–3,210,716) | 520,011 (511,096–548,108) | 4.80× |
| open | private | 1 | 1,555,950 (1,373,848–2,186,433) | 369,013 (348,201–371,953) | 4.22× |
| open | private | 2 | 4,253,455 (3,715,988–4,324,558) | 468,563 (454,335–473,847) | 9.08× |
| open | private | 4 | 4,077,378 (3,117,298–4,707,062) | 530,407 (485,115–543,673) | 7.69× |
| stat | same | 1 | 3,595,369 (3,060,329–3,912,404) | 629,172 (610,516–655,952) | 5.71× |
| stat | same | 2 | 3,552,416 (3,127,012–6,978,109) | 752,695 (736,000–756,624) | 4.72× |
| stat | same | 4 | 5,240,604 (3,664,843–5,879,027) | 877,112 (857,148–913,027) | 5.97× |
| stat | private | 1 | 2,689,077 (2,265,084–3,253,356) | 647,307 (603,790–661,404) | 4.15× |
| stat | private | 2 | 5,169,510 (4,537,579–6,295,445) | 789,921 (770,030–795,140) | 6.54× |
| stat | private | 4 | 5,822,451 (3,988,410–7,124,711) | 914,958 (873,472–926,039) | 6.36× |

The largest observed gap was 9.08× with two workers opening separate files. The measurements include the syscall and VFS pathname paths. They do not isolate an ext4 bottleneck.

### Single-worker syscall and pathname control

The matched C1582 Linux and ext4-only Oxide guests ran the same static binary. Each value is the median of six rotated 100,000-call samples on one pinned vCPU. The two stat calls used the same syscall, flags, output structure and inode. [Raw samples](C1587-warm-stat-cost.csv) · [Method and kernel identities](C1582-desktop-vfs-baseline.md#warm-syscall-and-pathname-control)

| Operation | Linux ns/call | Oxide ns/call |
|---|---:|---:|
| gettid | 42.16 | 224.08 |
| newfstatat by open fd | 115.72 | 623.99 |
| newfstatat by name | 249.73 | 1,402.25 |
| Within-round named stat minus fd stat | 133.65 | 770.81 |

The extra cost of using a name differs by 637.16 ns between kernels, about 55% of the 1,152.52 ns named-stat gap. The 181.92 ns gettid gap includes the syscall handler and return. Individual pathname functions and multiworker scaling require separate attribution.

### Terminal startup

Each accepted trace covers the successful start exec through the first foreground Bash prompt write. The GNOME trace also requires a terminal-server exec. Times include strace overhead. Counts and elapsed times below are separate medians over accepted launches. Linux GNOME had two valid samples, so its median is their midpoint. Oxide used the B3631 plus B3632 fork-return repair ELF `fa79d3aefc47`. [Traces and acceptance criteria](C1582-desktop-vfs-baseline.md)

| Launch | Linux valid / attempted | Oxide valid / attempted | Linux median calls | Oxide median calls | Linux median traced seconds | Oxide median traced seconds |
|---|---:|---:|---:|---:|---:|---:|
| GNOME Terminal | 2/3 | 3/3 | 33,314.5 | 48,982 | 1.931403 | 10.568602 |
| PTY Bash | 3/3 | 3/3 | 6,431 | 6,075 | 0.345022 | 1.090229 |

Linux's third GNOME trace contained an unknown syscall. The ext4-only Oxide control yielded 0/6 valid terminal traces. The revised Oxide kernel yielded 6/6, including two GNOME traces whose split prompt writes were verified by replaying the raw records. Oxide GNOME made 15,988–16,323 CLOCK_MONOTONIC syscalls per launch, versus zero in the accepted Linux traces. A 100-call vDSO control reproduced the fallback. The effect on elapsed startup time remains unmeasured.

### Cache-hit pathname profile and repair

The same C1587 executable ran on uninstrumented Oxide main (`3edd22039`), the B3638 candidate (`e209746c6`) and the identical main ELF again. Each guest used a private copy of the same root image, one pinned worker and six rotated rounds of 100,000 successful calls per operation. The first baseline ran during compilation on other physical cores. The reverse-order control followed the candidate after compilation ended. [All 54 raw samples](B3638-path-cost.csv)

| Median ns/call | Main first | Candidate | Main last |
|---|---:|---:|---:|
| gettid | 250.44 | 232.50 | 224.80 |
| Stat by open fd | 695.19 | 633.06 | 617.63 |
| Stat by name | 1,573.50 | 1,232.48 | 1,366.49 |
| Within-round name minus fd | 876.71 | 589.67 | 743.20 |

Against the quieter final baseline, named stat took 9.8% less time and the extra cost of using a name fell by 20.7%. The raw gettid and fd-stat controls were 3.4% and 2.5% slower on the candidate. These figures cover a warm one-component pathname on one worker. Default release ELF SHA-256 values were `2f8d20970a21bc69eb8f722923846937c389f10275d45b774b8830acbed56d11` for main and `7ea633a39f1b448d42c32fe04964f714d63b555b82b0f81e8ac68ee500c70c9c` for the candidate.

A separate instrumented main guest recorded 605,000 additional positive dcache hits between its first and last profiler dumps. Backend lookups stayed at 17 and ext4 directory lookups stayed at 14. Its final cumulative means were 296 ns for the parent directory search-permission check, 171 ns for root selection, 100 ns for child lookup and 82 ns for the nested dcache probe. The permission check copied the registered hook vector for each component. B3638 publishes one ordered list on registration and invokes the retained providers on every check. The ordinary resolver now reads the task's mounted root before consulting namespace or boot fallback state. Cached inode acquisition keeps its RCU guard through the reference handoff. The combined timing does not isolate each change's contribution. [Permission dispatch](../crates/kernel/security/src/lsm/hooks.rs) · [Root selection](../crates/kernel/syscalls/src/pathresolve/root.rs) · [Dentry lookup](../crates/kernel/vfs/src/dcache/alloc.rs)

After the B3641 rename repair, the same single-worker control on Oxide ELF `841cd819bb218b8aba28314a1557d34a396edb561d2135cc18df66d6d40d7fed` measured 233.88 ns for gettid, 616.18 ns for fd stat and 1195.45 ns for named stat. The paired pathname increment was 578.37 ns (range 557.71–594.00 ns), overlapping the earlier B3638 range. This regression check includes intervening main changes. [All 18 raw samples](B3641-path-cost.csv)

The regular stat and open paths share the VFS component hash keyed by parent dentry and name. Directory children also have a per-parent enumeration and teardown index. Create publishes the canonical dentry, unlink removes or negates the binding and rename updates the old and new hash keys. The profile recorded no additional backend directory work in the measured interval. [Component lookup](../crates/kernel/vfs/src/namei/child.rs) · [Rename](../crates/kernel/vfs/src/dcache/rename.rs)

### Written performance targets and open measurements

| Project specification | p99 cycle budget |
|---|---|
| VFS cached pathname lookup, one / five components | 250 / 1,000 |
| VFS read / write on a page-cache hit, write without dirty propagation | 1,500 / 2,000 |
| VFS cached fstat | 600 |
| Page-cache read hit / miss submission excluding disk wait | 600 / 3,000 |
| Page-cache write dirty path | 800 |
| Clean-inode fsync / uncontended block submission | 1,500 / 1,500 |

The reference platform is a frequency-locked Zen 4 or Cortex-X3. The general no-I/O syscall entry/dispatch/return budget is 800 p99 cycles. The CI hot-path regression rule flags a change greater than 5% absent a justification trailer. Worker throughput and traced wall time cannot establish these p99 budgets. [VFS §9](../docs/16-vfs.md) · [Block and page cache §6](../docs/17-block-and-pagecache.md) · [Performance §1](../docs/04-performance.md)

Paired p99 cycle measurements remain open for the listed paths. The evidence here also leaves cold pathname/cache misses, buffered and direct read/write throughput, dirty fsync/fdatasync latency, journal commit/checkpoint latency, mount/replay time, ARM performance, and the final C1583 kernel's performance unmeasured. The block specification treats disk-bound work as hardware-limited. Filesystem conformance passes and offline e2fsck establish separate correctness outcomes.


### Common syscall costs

Matched guest controls take 42.16 ns for Linux gettid, 115.72 ns for descriptor stat and 249.73 ns for one-component pathname stat. On B3638 those same operations took 232.50, 633.06 and 1,232.48 ns. The remaining ratios are 5.51×, 5.47× and 4.94× respectively. These are single-worker warmed calls with six 100,000-call samples in each guest.

C1592 timed gettid subphases on x86 in the kernel built with debug-syscost. The final dump includes roughly 606,000 on-CPU observations in each row. An empty measurement span averaged 7 ns. The table reports unadjusted means. Debug timing adds work, so adding its rows or subtracting them from the uninstrumented median would misattribute costs.

| Scope | Instrumented mean ns |
|---|---:|
| Close user CPU-accounting interval | 17 |
| Entry setup through recording the user register snapshot | 49 |
| Entry work before routing the call | 29 |
| Return work after dispatch, before the return-to-user loop | 19 |
| Prepare return to userspace, including pending-work checks | 103 |
| Open user CPU-accounting interval | 17 |

The return-to-user loop is the largest measured common span. Its entry also serves IRQ, exception and NT returns. Any optimization must preserve those paths and measure an uninstrumented guest.

The release repair takes one current-task reference per return-work pass and consults callback readiness only for NT tasks. Native termination, signal and restart handling keep their existing owners. Each column below is a median over six rotated samples of 100,000 successful calls. The unchanged middle run brackets the change in run order. Identical x86 QEMU configuration, guest init, filesystem input and host CPU affinity were used throughout. [Raw samples](C1592-syscall-cost.csv)

| Release ns/call | Candidate first | Original | Candidate last |
|---|---:|---:|---:|
| gettid | 201.80 | 233.57 | 199.65 |
| Descriptor stat | 629.07 | 643.61 | 609.63 |
| Named stat | 1,193.52 | 1,223.85 | 1,194.18 |

Relative to the original build, gettid latency fell 13.6–14.5%, descriptor stat 2.3–5.3%, and named stat 2.4–2.5%. The candidate still took about 4.7–4.8 times the earlier Linux gettid median. B3643 independently reduced descriptor stat from 663.60 to 609.45 ns, with essentially unchanged named stat. Those separate experiments do not establish an additive speedup. [B3643 measurements](B3643-fd-stat-cost.csv)

### User pathname import

One pinned x86 guest worker used `newfstatat` on three hard links to the same inode. Each name and its terminating NUL fit at the beginning or end of a 4 KiB page. Both placements have the same 8-byte alignment. The values are whole-syscall median ns/call at page start / page end, over six rotated 50,000-call samples per placement. All guests used identical userspace and a fresh copy of the same filesystem on host CPUs 6–9. [Probe](../tools/perf/path-import-cost.c) · [Raw timings including the intermediate candidate](B3645-path-import.csv)

| Name bytes | Fedora Linux | Oxide before | Oxide final |
|---:|---:|---:|---:|
| 7 | 243.16 / 244.27 | 1,242.11 / 1,242.64 | 1,224.28 / 1,228.59 |
| 39 | 248.90 / 246.73 | 1,493.47 / 1,439.67 | 1,276.19 / 1,282.33 |
| 255 | 295.47 / 296.26 | 1,955.67 / 1,913.64 | 1,874.67 / 1,872.43 |

The baseline's 39-byte page-start name caused a 32-byte prefix copy, then a second copy starting at byte zero. Its owned buffer grew to 4,096 bytes and was zero-filled before the second copy. The same name at page end required a 40-byte second copy. The Fedora guest binary tests eight bytes for NUL at a time. B3645 reads 40 bytes for this aligned name in either position and reuses the result allocation for UTF-8. It applies length limits to the original bytes and uses the existing VFS codec for other input. The seven-byte case already fit the previous inline prefix. Both production x86 kernels pass exactly 144 bytes to the stat copyout. Oxide also looks up writable VMA coverage before the fault-recovering copy. The cost of that preflight was not isolated.

The first word-bounded version still searched each word byte by byte. Its 255-byte end-of-page median rose from 1,913.64 ns to 1,964.74 ns. The final version tests a whole word for NUL and checks the page boundary once per segment. The mount-family pathname reader separately checks VMA read permission and imports individual bytes. Its filesystem-option reader also validates UTF-8 and has a separate truncation contract. The mount-family paths were outside this workload. [Shared string reader](../crates/kernel/uaccess/src/cstr.rs) · [Mount-family reader](../crates/kernel/syscalls/src/mount_common.rs)

The default-release baseline SHA-256 is `8226a21e27672e04522337fc347d1b61bcdf7ca11ed05a07cd7eeca54f55346f`. The final SHA-256 is `8e6b9dfd65eecdb5c02891c6d7b1b153f18a9299e31854ef655f68df14156a36`. Guest init SHA-256 `eb214a41114be763039db8edbada9453db6b0814fa1a122baaa287a1bcae7098`. Fedora Linux 6.19.14-108.fc42.x86_64.

### B3649 stat copyout

Legacy stat-family calls now use their existing fault-recoverable usercopy directly after metadata conversion. On x86, two alternating pairs of release guest runs measured fd-stat at 373–418 ns before and 293–295 ns after. Warm named stat took 720–802 ns before and 638–639 ns after. The gettid control varied from 151 to 174 ns. Each boot ran six rotated 100,000-call samples per operation on fixed vCPUs. The corrected guest passed demand paging, copy-on-write, cross-page buffers, read-only and unmapped outputs, and error ordering. The target-inode authorization change was outside this comparison. [Raw samples](B3649-stat-copyout.csv)

### Warm syscall attribution (B3650)

The table gives ns/call. Each entry is the median of six rotated 100,000-call batches in one x86-64 KVM boot. The worker ran on guest CPU 0 with each vCPU pinned to its own host CPU. Each boot used the same static probe and a fresh image of the same ext4 fixture. The previous candidate includes the borrowed name, paired cwd/root lookup, I/O bitmap return gate and scheduler policy read. The merged source includes those changes. Ratios use the mean of the two boot medians on each kernel. Compiler and emulator jobs using sibling hardware threads were excluded from these timing runs. [Individual batches](B3650-stat-trials.csv)

| Warm operation | Main before this branch | Previous candidate A / B | Integrated A / B | Linux A / B | Integrated / Linux |
|---|---:|---:|---:|---:|---:|
| gettid | 164.54 | 142.38 / 145.50 | 86.99 / 85.38 | 41.24 / 42.15 | 2.07× |
| fd-stat | 315.35 | 290.41 / 290.27 | 221.38 / 213.14 | 116.12 / 113.01 | 1.90× |
| path-stat | 671.84 | 538.64 / 543.18 | 413.98 / 400.31 | 243.50 / 247.54 | 1.66× |

Single-step traces through one successful call per workload counted 1,027 → 596 kernel instructions for gettid, 2,541 → 1,887 for fd-stat, and 5,245 → 4,032 for named stat, previous candidate to integrated. Gettid now enters zero spinning-lock trace frames. Single-step durations are excluded. Function times are exclusive estimates from separate release runs using host CPU-clock sampling of the pinned vCPU. The table retains every function executed by either stepped kernel. Zero instruction count means absent from that trace. A function with no timing samples is marked unobserved. [Executed functions, entry counts and timing estimates](B3650-stat-functions.csv)

Both builds retained preemption diagnostics. The workload used the boot security state before policy load and a single cached pathname component. Loaded-policy costs, cold walks and concurrent access are outside these ratios. KI-0035 tracks the remaining syscall performance gap.


### Housekeeping CPU accounting, lock tracing and cached inode binding

The x86 release comparison used a warm single-component ext4 pathname before security policy load. Four vCPUs were pinned to host CPUs 2–5 and the worker to guest CPU 0. Each cell lists two boot medians in ns/call, each from six rotated batches of 100,000 calls. Ratios use all twelve batches. Fedora used its normal housekeeping CPU accounting. The previous build is the B3650 integrated release used above.

| Operation | Fedora | Previous Oxide | New Oxide with lock tracing | New Oxide default | Default / Fedora |
|---|---:|---:|---:|---:|---:|
| gettid | 56.0, 43.6 | 87.5, 89.2 | 80.0, 56.1 | 58.9, 59.9 | 1.20× |
| fd-stat | 173.1, 118.8 | 221.8, 228.5 | 253.2, 192.9 | 176.6, 182.2 | 1.19× |
| path-stat | 418.0, 255.5 | 427.0, 443.7 | 504.9, 364.5 | 325.8, 337.5 | 0.99× |

The first Fedora and tracing boots show substantial host variance. The pooled ratios are descriptive only. Relative to the faster Fedora boot, Oxide took 1.35–1.37× for gettid, 1.49–1.53× for fd-stat and 1.28–1.32× for path-stat. These runs do not establish parity.

Periodic timer interrupts classify CPU time from the interrupted privilege level. Reported task and group times use scheduler execution time. Early one-shot deadlines service timers independently of the scheduler quantum. The default retains preemption fault detection. Optional lock-site tracing uses the same code revision. Cached inode reads pin a shared RCU binding. Reentrant replacement retains the incoming icache hold.

[B3652 function measurements](B3652-stat-functions.csv) records executed instructions and function-entry visits for one syscall per case and exclusive sampled costs from a separate run. Blank timings mean no sample resolved to that function. Blank instruction counts denote functions seen only during sampling. Neither measurement gives an exact duration for an individual invocation.

| Focused guest check | Linux x86 | Oxide x86 | Oxide ARM64 |
|---|---|---|---|
| Virtual timer with handler, sleeping thread CPU clock, child system time through wait4, nonzero matching process stat aliases | Pass | Pass | Pass |
| Upstream POSIX timers | 19/19 | 15/19, same four failures on the previous release (KI-0965) | Unmeasured |
| Blocked syscall snapshot, six-argument mmap, seccomp and mount identity probes | Prior controls above | Pass | Unmeasured for this change |

ARM PID 1 and its forked children now inherit a mapped vDSO and signal restorer. The original direct-fork handler probe exited with signal 11 on the prior ARM kernel. KI-0035 remains open for the syscall latency gap.

### POSIX timer lifecycle after B3653

| Unmodified timers selftest | Fedora x86 | Previous Oxide x86 | New Oxide x86 | Previous Oxide ARM64 | New Oxide ARM64 |
|---|---:|---:|---:|---:|---:|
| All cases | 19/19 | 15/19 | 19/19 | 14/19 | 18/19 |
| Exact timer ID restore followed by ordinary allocation (case 1) | Pass | Fail | Pass | Fail | Pass |
| Rearm and delete with an undelivered signal (cases 10, 11) | Pass | Fail | Pass | Fail | Pass |
| Monotonic timer overrun after deleting a timer with blocked SIGUSR1 (case 17) | Pass | Fail | Pass | Fail | Pass |
| ITIMER_VIRTUAL elapsed wall-time tolerance (case 2) | Pass | Pass | Pass | Fail | Fail |

The diagnostic run on old x86 returned timer ID 0 after restoring and deleting ID 8. Rearm and delete each delivered one stale signal. In the monotonic overrun case, an expiration from a deleted timer still supplied the signal payload. The new kernel keeps each timer's identity and arm generation through dequeue. The same-signo regression returned both live timer records and the replacement payload 44 on Linux and Oxide. Old Oxide lost one record and returned the deleted timer's payload 33.

The ARM wall-time test compares a 2-second user-CPU timer with elapsed wall time. Pinned two-vCPU TCG probes fired after 2.00–2.03 seconds of raw user CPU despite substantially longer wall time. Matched Fedora had 3–5 involuntary context switches in the cited controls, while Oxide had 963–17,142. Separate procfs deltas identify heavy kworker and kworkermgr activity. B3654 resolved KI-0967 as measured below.

### ARM virtual timer after B3654

| Unmodified Linux POSIX timer suite | B3653 | B3654 |
|---|---:|---:|
| Oxide ARM64, two-vCPU Cortex-A72 QEMU TCG | 18/19 | 19/19 on two successive boots |
| Oxide x86-64 | 19/19 | 19/19 |

The thermal worker rearmed a one-second delay as one microsecond. Using typed durations corrected the cadence, but case 2 still took 3.267 seconds. The HDA controller also stalled during codec enumeration and repeatedly slept for 10 microseconds. The driver now acknowledges responses and wakes the waiting command through the IRQ path. A separate ARM guest identified the HDA codec at `/dev/snd/controlC1`. The boot thread now exits after starting PID 1, leaving idle handling to the scheduler.

| Pinned vCPU 0 probe, two-second user timer | Thermal fix alone | All fixes |
|---|---:|---:|
| Wall time | 4.580 s | 2.098 s |
| Involuntary switches | 21,622 | 3 |
| User CPU time at delivery | 2.020 s | 2.090 s |

The probe values are one run per build. The upstream suite used its original 0.5-second tolerance on both ARM boots.

## B3658 additional paired coverage

Ten additional unchanged cases ran on matched 4 GiB, two-vCPU x86 guests. Linux passed all ten. Oxide passed ext4/036, ext4/037, generic/029, generic/030, generic/071, generic/568, generic/796 and generic/797. Oxide failed ext4/038 reserved-orphan-head recovery and generic/092 preallocation/truncate extent reporting. No skips. Inputs and complete outputs remain in the single current paired workspace `/home/nd/ai/ext4-current`. The cases CSV records each result. Neither failure is credited as repaired pending rerun.

B3658 batch 2 reran both failures and added ten original cases. Linux passed all twelve. Oxide passed ext4/021, ext4/038, generic/023, generic/024, generic/025, generic/092, generic/245, generic/377, generic/471, generic/799 and generic/806. Generic/755 failed because target ctime did not change after unlink. Generic/471 completed successfully in 520 seconds on Oxide, while Linux recorded zero whole seconds. This candidate predates shared ordinary-mount batching and its timing remains the pre-repair baseline. The complete guest result archive was extracted manually after a host runner parsing failure following the completion sentinel. No case result was inferred from that host error.

### B3658 frozen release guest rerun

The headless x86 release ELF SHA-256 `29c3156e595880e681bfc4403202a3f13163add96598a0ade0857f61a130079d` passed ext4/039, generic/471 and generic/755 on 4 GiB, two vCPUs pinned to host CPUs 6 and 8. The same pinned Linux control passed all three. Complete xUnit, console, shell trace and whole-second timings remain in `/home/nd/ai/ext4-current/history/batch4-oxide/results`; Linux control is `history/batch3-linux/results`.

| Original case | Linux seconds | Oxide seconds | Observation |
|---|---:|---:|---|
| ext4/039 | 4 | 9 | Twelve ENOSPC writes complete without the previous OOM/page-table panic; upstream scratch fsck exits zero. |
| generic/471 | 1 | 4 | Directory create/rewind/remove passes, versus 520 s on the pre-batching Oxide candidate. Whole-second timing does not establish syscall parity. |
| generic/755 | 2 | 2 | Unlink updates the target inode ctime. |

Host offline e2fsck of TEST_DEV returned zero. The final scratch signature was deliberately wiped by the upstream runner before later cases; its host post-run check cannot establish the ext4/039 disk state. The guest trace records that case's successful fsck before the wipe. An isolated repeat of unchanged ext4/039 then passed in 10 s; its retained scratch image passed host e2fsck -fn with all five passes and exit zero. KI-1004 remains open despite this successful non-abort workload. ARM release compilation is separate from runtime qualification.

### B3658 ARM boot prerequisite

The ARM init loader waited while reading the dynamic linker through ext4. Live device state showed the request completed and reaped, its IoWait success flag set, and the boot task queued on CPU0. Both CPUs were idle. CPU0's timer PPI 27 was pending but disabled (`GICR_ISENABLER0=0x3`, `GICR_ISPENDR0=0x08000000`, `CNTV_CTL=5`); CPU1 had it enabled. Timer enable after PID1 construction was too late for boot-loader I/O. KI-1010 moves clockevent setup to per-CPU bringup and closes the final reschedule-to-WFI window. Eight focused controls passed.

Both release builds passed. The repaired ARM headless service probe completed with status zero after service ELF loading, 100 process launches, namespace creation, and 100 file/link/rename/content checks. Host e2fsck of the stopped root image returned zero. Evidence is `/home/nd/ai/ext4-current/arm-clockevent-service-probe.log`, `arm-probe-live-init.txt` and `arm-root-post-clockevent-probe.fsck`. This is service/boot evidence, not graphical desktop qualification. The final raw-directory-size correction and module moves require the final integrated artifacts below.

### B3658 delayed allocation and orphan eviction

On the integrated B3658 working tree, the ext4 unit suite and 13 targeted image-test binaries passed 583 tests, with zero failures or skips. The VFS quota unit selection passed 61 tests. These totals include existing controls. They add no original fstests or pinned KUnit registrations to the counts above. Logs are `/tmp/B3658-physical-freeze-final.log` and `/tmp/B3658-vfs-delalloc-quota.log`.

| Native contract | Observation |
|---|---|
| Buffered and shared-mapping admission | New holes consume physical capacity at dirtying. Overwrites share a claim. Sparse 1 KiB subblocks and concurrent 4 KiB pages within a 64 KiB filesystem block retain their data after writeback. A failed shared fault leaves the remaining space available. |
| Allocation and persistence | KEEP_SIZE preallocation, unwritten extents, legacy indirect data, inline conversion, truncate/regrow, FIEMAP and SEEK observe the same pending ranges. A sparse file filled the volume to ENOSPC and persisted every accepted block. Ten e2fsck image controls passed. |
| Quota and final unlink | Write admission returns EDQUOT at the hard limit. Project transfer, quota activation over dirty data, failed writeback/retry and final orphan eviction preserve allocated and reserved bytes. Final orphan cleanup observes filesystem-internal freeze admission. |
| Enclosing transaction abort | A subsequent independent native control failed. The outer journal abort restored 965 bitmap blocks after an inner writeback had succeeded, but statfs reported 965 free instead of the 964 backing the original dirty byte. KI-1004 tracks journal ownership and rollback publication. This control is outside the 583 passing tests. |
| Unchanged ext4/039 | Matched Fedora Linux formatted 16,384 4 KiB scratch blocks with a 1,024-block journal. All 12 one-MiB unbounded dd runs reported ENOSPC, and the case passed in 4 s. The earlier Oxide execution stopped after two OOM kills and a page-table allocation panic. The frozen reservation candidate passed in 9 s with all 12 pressure writes returning ENOSPC and the upstream post-test fsck returning zero. |

### Shared transaction ownership

A nested handle joins the current transaction. Finishing a handle with an ordinary operation error can leave valid earlier mappings and data in that transaction. Synchronous commit establishes durability. A journal-wide abort rejects future handles and prevents later commits. KI-1004 and KI-1007 track allocation and error handling across these boundaries. In the failing two-writer image control a single 1 KiB logical block held two allocated sectors and 1,024 delayed bytes simultaneously. The earlier single-writer rollback reproduction above established lost accounting under the existing closure contract.

| Status | Branch | Production owner | Publication and error contract | Native evidence or remaining work |
|---|---|---|---|---|
| Active | B3658 | Block allocator, free and known-address replay claims | Prepare bitmap, descriptor checksum/count and superblock count while holding the group and descriptor locks. Publish all three together. | All three preparation faults for ordinary block and known-address inode allocation preserved each bitmap and both counters, live inside a successful handle and after commit/reopen. |
| Active | B3658 | Extent/legacy insertion, fallocate, buffered allocation and writeback | Keep the original reservation during disconnected allocation. On successful mapping settle physical and quota claims. After a later data error retain completed sub-blocks and retry only the remainder. | Data EIO on a later cluster preserved submitted sub-blocks and their quota, with the failed sub-block dirty for retry. Extent and indirect path tests observed a freed physical block still reachable after inode EIO on the former code. The repaired path and inode slot publish together. A partial indirect write to a reused block preserved zeros around its byte on disk. |
| Audit | B3658 | Create, mkdir, symlink, mknod, anonymous inode | The inode bitmap is visible before initialization, inherited ACLs and name insertion in `ialloc/create`. A directory allocates and initializes its dot block before insertion, then updates used-directory and parent-link counts. A long symlink owns blocks before publication. Anonymous creation allocates its zero-link inode before ACL and orphan insertion. The create wrapper refunds quota on any error. Give the disconnected inode a cleanup owner until the dirent takes ownership, and the anonymous file an orphan before exposure. Maintain allocation and directory counts at their allocation owner. | Inject errors after inode allocation, payload/ACL write, name insertion and anonymous orphan insertion. Check cold name, target nlink, parent count, allocation bitmaps, data blocks and quota. Late inode-dirty failure after a successful name insertion requires consistent ownership of the reachable inode. |
| Repair | B3658 | Directory removal and overwrite, KI-1008 and KI-1009 | The former `rmdir_in_transaction` freed the slot, blocks and directory quota with a file reference outstanding. `plain_rename` converted a victim read error to a missing inode. Remove the name and persist zero links and orphan membership. Rmdir clears live size, replacement retains live size, and the serialized directory size survives both until eviction. Final eviction owns blocks, used-directory count and quota. | All 41 image tests passed. The held directory FD assertions distinguish zero live size after rmdir from retained live size after replacement. Both retain the original 1 KiB serialized size and blocks until final close. Cold lookup, allocation and quota, five preflight read failures and two offline fsck controls passed. |
| Audit | B3658 | Link, unlink, HTree insertion, rename and exchange | `add_hard_link` inserts the name before incrementing nlink. Unlink deletes the dirent before fallible nlink, orphan and timestamp writes. `plain_rename` removes the victim before inserting the replacement and creates a whiteout after removing the source. `cross_rename` deletes both names before adding either. Under the VFS parent/victim locks, validate both slots and dotdot first, allocate a whiteout before publishing it, retarget existing slots in place, and release only unlinked or unexposed objects. Directory splits need a separate allocation/publication audit. | Fail destination growth at ENOSPC, whiteout initialization, source/destination dirblock edits and dotdot updates. Test shared-transaction neighbor survival, same-inode aliases, held victim, parent links, namespace and cold fsck. Distinguish pre-publication operation errors from journal-access or dirty-buffer errors that abort the handle. |
| Audit | B3658 | Xattr entry replacement and shared blocks | `store_xattrs` may increment an existing external block ref or overwrite a live single-owner block before installing its inode pointer. On inode-write failure its explicit cleanup frees a newly allocated block only. Moving to ibody detaches the pointer before releasing old storage. The inode's VFS xattr cache changes only on success. Keep the parent attribute mutation serialized and hold the shared block owner through read/compare/refcount modification. Reserve owner quota and acquire storage before publishing the parent's new entries. Release the old storage after the switch. | Two parent inodes share one external block. Race replace/remove, inject at shared acquisition, pointer write and old-block release. Assert warm/cold values agree and check each shared refcount, quota and bitmap. |
| Audit | B3658 | External EA inode and quota | `lookup_create_ea_inode` increments a matching EA inode or allocates and writes a new one before its entry exists. Later EA acquires, encoding, shared-block selection and writes can fail without dropping all provisional refs. `inc_ea_inode_ref` reads before acquiring the write-buffer lock. The batched handle releases its transaction gate during the operation. Serialize ref transitions on the EA inode and hold shared-block references through cache lookup and reuse. Release each acquired ref on failure before entry publication. Final zero-ref EA deletion belongs to orphan/eviction. | Share one large value between two parents and fault the next value, EA data block, parent pointer or old-EA release. Check live/cold values, hidden inode refcounts, data and inode bitmaps, exact per-parent quota and offline fsck. Named/hidden quota qtree insertion remains a separate owner audit. |
| Audit | B3658 | Truncate, punch, shift and tree reconstruction | Keep the reachable tree and block bitmap consistent across interruptions. Persist orphan membership across an incomplete truncate. | Review multi-leaf tree changes and partially freed extents. |
| Active | B3658 | Journal recovery | Mount-private replay can validate a complete redo stream before publishing it. Retain the durable recovery record until replacement data is safe. | Recovery owner covers power-cut/reopen and offline fsck. |
| Open | B3658 | Journal handle lifetime | Admit concurrent handles, track outstanding handles and seal shared transactions. Retire per-handle LBA before-images and last-writer rollback after all mutating callers have operation-owned cleanup. | Existing generic rollback controls use an internal closure contract. Replace those expectations with verified operation, shared-commit and journal-abort results when the owners have migrated. |

The frozen allocator and file-mapping cohort passed 670 native ext4 checks across the unit suite and 22 image binaries, with zero failures or skips. The block/inode preparation test then reran with all three inode failpoints enabled. Earlier VFS quota controls contributed 61 passes. Raw results are in `/tmp/B3658-owner-combined.log`, `/tmp/B3658-owner-inode-bitmap.log` and `/tmp/B3658-vfs-delalloc-quota.log`. These results cover one migration cohort. KI-1007 remains open across the other shared-handle callers.

### Native behavioral contracts for the 71 ext4 fstests

The external scripts specify observable behavior. The table assigns each numbered case to its production entry point and a native Rust test fixture. The fixture column identifies where to exercise the behavior. Coverage credit requires independently authored assertions, a result, and an input that distinguishes the faulty implementation. Existing tests named here provide starting fixtures. The case CSV separately records observed external runs.

| ext4/ cases | Native assertion and production owner | Rust test fixture or missing capability |
|---|---|---|
| 001 | Exercise ZERO_RANGE on holes, unwritten and written extents. Check bytes at the edges, extent state and EOF via the mounted file. | `zero_range_image`, `unwritten_convert_image`, VFS fallocate |
| 003, 058 | Exercise multi-block allocator normalization on BIGALLOC and allocation pressure in groups of 256 allocation units respectively. Remount and verify allocated blocks and counters. | `mballoc_conformance`, `balloc_image`. Independently authored one-block/eight-block cases pass all three mapped block sizes with reopen, counters and e2fsck. |
| 004, 023 | Restore a stream dump of a populated filesystem and compare both namespaces. Separately verify that a metadata-rich populated image can be saved, checked and reopened. | Mounted-file creation, attributes, read and readdir plus external dump/restore and e2fsprogs oracles. |
| 005 | Request extent-to-indirect migration of a file with an initial hole. Verify the map and file contents across success or refusal. | `fs_ioc_flags_image`, VFS fileattr, `extent_rw/legacy` |
| 006 | Populate a checksummed disk, apply reproducible corruptions, exercise mount and file operations, then check repair convergence and exercise the repaired image. | `csum_image`, `e2fsck_image`. Retain mutation locations and expected outcomes per input. |
| 007, 008 | Corrupt the primary superblock or group descriptors. Reject the bad image at mount, then exercise the repaired filesystem. | `Mount::open`, `mount_image`, `csum_image` |
| 009, 010 | Corrupt block or inode bitmaps. Attempt allocation through fallocate or create respectively, check refusal or constrained progress, repair and repeat. | `balloc_image`, `ialloc_image`, `e2fsck_image` |
| 011, 012 | Admit a healthy MMP/journal image, reject a corrupted MMP block or internal journal superblock, then admit the repaired image. | Mount admission, MMP feature owner, JBD2 decoder, `journal_image`. MMP support needs a healthy read-write control. |
| 013, 014 | Corrupt a populated inode-table block or the root directory block. Exercise lookups and modifications and check the repaired tree and allocation state. | Inode load and root-directory lookup, `dir_rw_image`, external repair |
| 015, 016, 017, 018 | Exercise the owner that consumes each damaged block. Append through a corrupt extent tree, mkdir through a corrupt leaf or HTree, and set an attribute with a corrupt external EA block respectively. Verify successful operations after repair. | `extent_rw_image`, `dir_rw_image`, `indexed_casefold`, `xattr_external_image` |
| 019 | Overwrite the data of a block-backed symlink. Lookup fails both before and after offline repair while the filesystem remains structurally valid. | VFS name resolution and ext4 symlink data read, `walk_image` |
| 020, 307, 308 | Move extents against a donor. Check a sub-block EOF, compare file digests after compaction, and compare data and FIEMAP through two swaps respectively. | ext4 MOVE_EXT ioctl, direct/block mapping and FIEMAP. `fiemap_image` covers the observation side. |
| 021 | Mount with a high journal sequence, create an inode and repeatedly fdatasync it. Check progress and correct transaction selection. | VFS fsync and mount transaction owner, `fsync_commit_image` |
| 022, 026 | Increase the requested extra inode size with differently placed attrs, then inspect surviving attrs and slot size. For EA_INODE, check attribute sizes on either side of the in-inode/external boundary and reference accounting. | Inode metadata dirtying and `xattr`, `xattr_image`, `xattr_external_image` |
| 024 | Create an encrypted partial-block file through a real policy/key, seed it as a linked orphan, and recover it during mount. | fscrypt and session keyring feeding `ialloc/orphan`; plain orphan coverage alone exercises a different path. |
| 025 | Reject an impossible first meta block group on a BIGALLOC and META_BG image without damaging metadata. Include a healthy same-feature image. | Checked ext4 group geometry at mount admission, `mount_image` |
| 027, 028, 029 | GETFSMAP must identify group metadata, bitmaps and inode tables, return identical records across batch sizes, and report a separately identified external journal device. | Filesystem-level GETFSMAP dispatch, group allocator and journal mapping. 029 needs two block devices. FIEMAP describes a different address space. |
| 030, 031, 047 | On DAX media verify data through journal-mode switching and through inline-data handling. Verify attempts to set the DAX inode flag on inline data return the expected error. | `rootfs/inode/dax`, fileattr owner in `rootfs/inode/meta`, `mount/inline`, PMEM-backed block fixture. F1650 supplies the real SMP2 PMEM mount/write/sync/reread prerequisite and the journal-owner regression, but did not run these three exact workloads. |
| 032, 033, 035 | Online grow across BIGALLOC cluster/group boundaries, the maximum representable inode count, and 1 KiB reserved-descriptor boundaries respectively. Check success/refusal at both sides and verify reopened geometry. | Resize ioctl and allocator/GDT publication. Use a sparse block-device fixture for the near-2³² inode case. |
| 034, 055 | Enforce hard user quota while performing an unwritten conversion under dioread_nolock,nodelalloc. Separately exercise ownership transfer and create/unlink against a malformed quota index. | `quota_buffered_writeback_image`, `quota_owner_project_transfer_image`, `quota_qtree_failures_image` |
| 036, 037, 038 | Recover a still-linked orphan. Check noload admission on a recovery-marked image. Reject or discard malformed orphan entries while preserving reserved inodes and their allocation bits. | `orphan_truncate_resume_image`, `readonly_mount_image`, `orphan_image`; all through mount admission. |
| 039, 050, 051 | Toggle an individual file's journaling mode during writes up to ENOSPC. Check checkpoint-with-zeroout via ioctl and inspect the entire journal after the superblock. Force shutdown, remount and validate the superblock checksum and counters. | `fs_ioc_flags_image`, `fsync_commit_image`, ioctl dispatch to JBD2 checkpoint and mount shutdown |
| 040, 041 | Load an inode with an invalid signed size, then try a buffered append at −1 and a direct append at −512. Verify safe rejection and no wrapped allocation. | Inode load, regular-file append and direct I/O, `extent_rw_image` |
| 042, 043, 044 | Compare statfs overhead accounting in ext variants, then verify time precision on 128-byte and 256-byte inode formats via live stat and disk. | VFS StatFs, `mount_opt_effects_image`, `signed_timestamps_image`, `ext3_mount_image` |
| 045, 048, 052 | Exercise the 65k subdirectory link threshold, check deleted dirent names are erased on deletion/conversion/split by inspecting raw blocks, and validate a deep LARGE_DIR after sustained directory growth. | `rootfs/inode/links`, `mount/dirs`, `htree`, `dir_rw_image`. Preserve distinct shallow, deep and raw-byte assertions. |
| 046, 054, 271 | Check written data across a 5 GiB preallocated file and remount, reject a write through a deliberately inconsistent extent index without partially updating the tree, and sparse-write/truncate a synchronous file under noload. | `extent_rw_image`, `unwritten_convert_image`, `zero_range_image`, `mount/transaction` |
| 049, 305 | A valid filesystem with large inode slots and small inode groups stays writable after background activity. Concurrent reads of ext4 mb_groups must survive repeated detach/reattach. | `itable_init`, mount lifecycle and procfs ext4 publication. Verify the proc entry exists and a successful read occurs before racing teardown. |
| 053 | Check mount/remount acceptance, rejection and published state across pairs of options, quota activation, journal device selection and dummy encryption. | VFS fs_context, `mount_opts`, `quota_mount_opts_image`, `quota_remount_image`; an active external journal and active quotas must exercise their real owners. |
| 056, 059, 060, 306 | Check sparse_super2 grow refusal and on-disk geometry, reject inconsistent reserved GDT with resize_inode off, grow a valid filesystem with resize_inode off, and allocate new blocks to a legacy indirect-format file after growth. | Resize ioctl, GDT/superblock, `extent_rw/legacy`, independent reopen and e2fsck |
| 057 | Set and get fresh UUIDs while writers run on a metadata_csum_seed filesystem. Verify identity and metadata checksums after reopen. | ext4 UUID ioctl and superblock persistence |
| 061, 062, 063 | Exercise atomic multiwriter I/O through unwritten conversion, atomic I/O under truncation and allocation pressure, and one multi-block atomic write spanning separately recorded contiguous extents. Check data units for tearing. | Block atomic units, VFS statx and RWF_ATOMIC, ext4 direct I/O and extent conversion. Include a device that actually advertises the requested units. |
| 301, 302, 303, 304 | Defragment concurrently with direct I/O to the file, buffered I/O to the file plus direct I/O to the donor, two movers sharing a donor, and randomized inplace compaction respectively. | MOVE_EXT ioctl and extent locking vs direct/buffered I/O. `dio_polled_image` provides file I/O fixtures. |

The paired harness currently exposes 512 MiB test and scratch virtio-blk devices. Read-only inspection of its base image and prepared payload found the e2fsprogs programs debugfs, e2image, e2fsck, mke2fs, resize2fs, tune2fs, dumpe2fs and e4defrag, plus keyctl, dmsetup, losetup, attr tools and staged xfs_io and compiled fstests helpers. The following prerequisites affect external guest verification and the design of native fixtures.

| Cases | Additional prerequisite |
|---|---|
| 004, 006 | The guest lacks dump/restore and e2fuzz respectively. The population helper also uses dumpe2fs, e2image, punch-alternating, popdir.pl and optionally Python/popattr.py. |
| 024 | The kernel must create a session keyring, accept an ext4 v1 encryption policy with the selected content and filename ciphers, write the file and recover it. The presence of keyctl alone does not exercise this. |
| 029 | The runner needs a separate `SCRATCH_LOGDEV` and `USE_EXTERNAL=yes`. The evidence disk carries guest results. |
| 030, 031, 047 | F1650 provides a guest-visible x86 virtio-pmem filesystem DAX device and proves `dax=inode`/`dax=always`. The paired fstests harness still attaches ordinary virtio-blk, and the exact journaling/inline-data workloads remain unrun. Installed qemu-system-aarch64 exposes no virtio-pmem model. |
| 032, 052, 053 | Loop control, registration in /proc/devices, and a usable backing store are required. 052 uses a 20 GiB sparse file with 400,020 inodes on TEST. 053 uses a 10 MiB loop journal and 1 GiB scratch. |
| 033 | Device mapper zero and snapshot targets, 4 GiB minimum scratch backing and the ext4 resize helper are required for the huge sparse logical device. |
| 034, 053, 055 | The base image lacks quota, setquota, quotacheck, quotaon and repquota. The suite probes quota sysctls and V2 format support. The nobody account exists. 055 additionally requires the absent fsgqa and fsgqa2 accounts. |
| 045, 046, 048, 056, 059, 060, 306 | Provision sufficient inode and block geometry. 045 creates more than 65,000 directories. 046 requires 6 GiB scratch, 048 formats 1 GiB, 056 requires 2 GiB, 059 requires 1 GiB, 060 requires 9 GiB and 306 grows to 1 GiB. |
| 061, 062, 063 | The block device and mounted file must report usable atomic write units. 063 needs a filesystem maximum of at least two blocks and xfs_io with pwrite -A. 061/062 need an atomic-capable fio with libaio, which the guest lacks. |
| 020, 301–304, 307, 308 | The defrag probe requires working MOVE_EXT, e4defrag, e4compact and FIEMAP. The concurrent 301–304 workloads also need fio with e4defrag and libaio engines, plus direct I/O. |

B3662 final ARM resumed build passed in2m03s; single guest completed filesystem/device shutdown and QEMU exited0, without the former secondary-stop timeout. Serial `aarch64-20261130-035916.log`; native capture still showed boot text although session processes ran, so no visible ARM desktop qualification. Eight focused CPU/mask controls passed, old acknowledgement control failed before repair. Both final source13f0138dd kernel hashes are in `B3662-final-kernels.sha256`. Raw ARM root/home headers remain nonjournalled/state0; no filesystem checker, repair or repeated suite was run. KI-1020 marker publication and KI-1021 stop acknowledgement are repaired; Subsequent lifecycle status is recorded below.


## Lifecycle integration

| Status | Branch | Scope | Focused evidence | Outstanding |
|---|---|---|---|---|
| MERGED | main@41b15e590 | Counted inode publication, mapped File retention, unlocked VMA retirement | Source b1d3b6d2c; 24 native cases; three shared mapped-file probes on Linux/x86/ARM | Device mapping lifetimes KI-1033/1034/1035; retained-disk persistence KI-1036/1037 |
| IMPLEMENTED | B3664-process-exit-mm-lifecycle | Live page-table detachment and process MM exit ordering | 13 native HAL/VMM/MM-slot cases; one matched child-exit/remount probe | ARM shutdown/persistence qualification KI-1025/1036/1037 |
| IMPLEMENTED | B3664-process-exit-mm-lifecycle | Shared task work, request MM users and driver callback handoff | 17 native task-work/Landlock/I/O/NT cases; actual x86 and ARM target compilation | Mode-specific I/O gaps remain separately tracked |
| IMPLEMENTED | B3664-process-exit-mm-lifecycle | Scheduler group lifetime through namespace unlink, migration and TaskFree | 11 native cases including reproduced ARM assertion and actual VFS-lock retirement regression | ARM shutdown/persistence qualification KI-1025/1036/1037 |

B3664 has 41 unique focused native cases across these scopes. These are shared-kernel lifecycle checks, not additional upstream ext4 cases; upstream inventory counts are unchanged. No full suite was rerun. Earlier candidate f273acd57 passed the new child-exit probe on Linux/x86/ARM and visibly ran x86 GNOME/Nautilus, but ARM later panicked while unlinking cgroup81 with one runnable entity. The invariant and a second VFS-lock retirement edge were reproduced natively before repair. Source1c41a0b1b passed the matched exit probe on both corrected guests. Actual x86 window and ARM native GPU showed GNOME/Nautilus at `/`. The former ARM cgroup panic did not recur; default ARM GTK console selection remains KI-1019. x86 completed normal poweroff/QEMU0 and root/home checker0, with home RECOVER1 still unqualified. ARM launcher exited143 after home/tmp unmount, before captured final poweroff (KI-1025); root/home checker4 diagnostics exactly match the old six/31 zero-dtime inode baseline. No disk repairs or copies; complete persistence remains unqualified.

B3665 source03a797527 repairs independent context/mount active ownership, original configuration-file state, abandoned-tree retirement and delayed mount cleanup. Exactly24 focused native cases passed:12 context/mount lifecycle,3 reserved-work,1 current task-work admission,1 original description across dup/reopen/O_PATH,1 keyed collision/exclusive probe,1 anonymous graft,5 linked syscall mount dispatch. Five regressions first failed on the old source. Actual x86/ARM target checks passed; no full suite, release build, new guest boot, persistence check or performance measurement for this cohort. Prior B3664 guest evidence does not qualify the changed lifecycle.

Separate open lifecycle gaps: path/cwd mount references KI-1059, cloned-file ownership KI-1062, generic final-file execution KI-1063, transactional clone graft/root/namespace accounting KI-1064/1066/1067; post-commit exec handling KI-1044/1045; I/O descriptor assignment, worker replenishment, SQ lifetime and mode notifications KI-1046/1048/1051–1056; general RCU waiter/callback execution ownership KI-1058. Source presence and target compilation do not qualify these surfaces. Performance has not been remeasured for this cohort; no 1:1 speed claim.


## Final file release and atomic producer admission

| Status | Branch | Contract | Evidence | Remaining scope |
|---|---|---|---|---|
| IMPLEMENTED | B3666-file-final-release | Stable description identity, logical FileRef/WeakFile lifetime, synchronous last close and shared deferred internal release | Source 473f0bff9; 23 focused native cases across the repair, including real Socket/BH final File delivery; no full suite | Extra construction allocations KI-1068; foreign wrapper lifetime KI-1069 |
| IMPLEMENTED | B3666-file-final-release | Atomic final-put/task-work publication, process-only reserved pool placement, outer IRQ and cancellation terminal guards | Lockdep witnessed both original socket-lock violations before repair; concurrent list/close and saturation/rearm/native offline controls pass; both actual target checks and release builds pass | Full live coordinator placement/call closure and grace KI-1073; general worker ceiling KI-1051 |
| GUEST-PASS | B3666-file-final-release | Discarded SCM_RIGHTS completes final writer release/wakeup; parent wait follows mapped writer release | Same two independent userspace cases pass on Linux, x86 and ARM; actual GPU screenshots show GNOME/Nautilus at `/`; both guests 4 GiB/2 CPU and normal poweroff/QEMU0 | Not an upstream ext4 test-count increase or general OS performance qualification |
| PARTIAL | B3666-file-final-release | Persistence across complete normal shutdown | Independent read-only checker returns 0 for x86 root/home; ARM returns 4 with exactly unchanged six root/31 home zero-dtime inode and bitmap diagnostics; no repairs or disk copies | x86 root state not-clean/home needs_recovery and ARM old consistency defects remain unqualified KI-1036/1037 |

Artifacts: `B3666-final-{x86,arm}-check.log`, `B3666-{x86,arm}-build.log`, kernel/stage SHA256 files, `{x86,arm}-{rights,exit-mm}-probe.json`, native GPU Nautilus screenshots, checker/header logs and `B3666-arm-persistence-delta.json` under `/home/nd/ai/ext4-current/`. The old ARM diagnostics were compared verbatim apart from valid final usage totals.

Matched hosted component measurements use 20 alternating process pairs on CPU 6 with allocator counts separate. Construction allocates 1→3 objects; logical clone/nonfinal put remains 3.2–4.2ns with zero allocations. Batch64 final put plus actual process/worker drain 57.6→71.7ns, batch 512: 69.0→70.2ns; paired deltas 14.3ns and1.2ns. Construction timing changes direction by batch size, so there is no general speed claim. This does not measure Linux syscall parity; KI-1068 tracks avoidable allocation cost.

KI-1074 repaired by B3667 source591fd5291: named UNIX datagram receive snapshots the existing queue before pop, rights disposal, GC and copying. The production `recvfrom_opts` boundary regression fails on the former socket/BH context and passes after repair; peek/truncation, last-rights logical expiry, exactly-once backend release, EAGAIN and shutdown EOF checked. No direct same-kind GC recursion or measured speedup claimed. B3666 socketpair guest observations do not qualify the named-datagram branch; no new guest run for this lock-scope repair. Logs `B3667-dgram-{red,green}.log` under the existing evidence directory.

## Final ext4 program gate

Candidate `0b6dd9aef` passed the paired SMP=2 gate on 2026-12-04. x86_64 emitted `EXT4_BIGALLOC_GUEST_PASS arch=x86_64` and `filesystem_publication: PASS append-replace xattr-concurrency directory-exchange` in 11 seconds. Aarch64 emitted the corresponding two markers in 55 seconds. Both guests answered the serial RX probe; neither retained log contains `[BUG]`, `[BADSTACK]`, `[FAULT]`, or `[PANIC]`. The harness killed both guests after their accepted markers because the power button produced no serial shutdown activity; this gate does not claim clean-shutdown persistence.

## Fresh-media VFS shutdown controls

| Status | Branch | Contract | Evidence | Remaining scope |
|---|---|---|---|---|
| IMPLEMENTED | B3726-ext4-remount-lifecycle | One VFS dirty-inode owner and one final superblock teardown owner | Source `292921e55`; private ext4 dirty registry/self-pin and Drop finalizers removed. `s_wb` retains canonical inodes through mapping writeback; zero logical-count eviction reaches linked page-cache discard or unlinked block/inode release before ext4 `put_super`. Focused VFS teardown4/4, mount callback17/17, freeze/failure6/6, ordinary reuse6/6, unlink12/12, coherency16/16, persistence2/2, generic nojournal sync1/1 and both kernel checks pass. Arc-based positive control fails. Final ARM/x86 smoke reached responsive userspace on attempt1. | Full hosted suite, clean guest shutdown and independent retained-media qualification remain open; smoke harness terminated both guests after their PASS markers when ACPI power-button shutdown was ignored. Upstream coverage totals unchanged; no performance claim. |
| NATIVE-PASS | C1595-ext4-shutdown-media | Final VFS superblock deactivation cleans journalled/orphan-file and nonjournalled media | Sourcefe3436423; two named cases on fresh32MiB images, real get_tree_bdev reuse, buffered writes, unlink-while-open, synchronous final fd close and last active-reference teardown; independent e2fsck -fn returns0 and debugfs reads persisted payload | Desktop owner teardown remains KI-1036/1037; no guest, power-cut, concurrent teardown or general performance qualification |
| GUEST-PASS | F1647-ext4-arm-shutdown-persistence | Retained root and home data survive an orderly ARM shutdown | Normal-feature SMP=2 guest reached graphical.target, wrote distinct root/home markers, synced, unmounted home, reached final block sync and virtio-blk shutdown, then QEMU exited naturally. Independent debugfs reads both markers and e2fsck -fn returns0 for both images. [Evidence](F1647-arm-shutdown-persistence.md) | The retained final owner exposed here is repaired and qualified by F1648. The non-reproducible atomic-schedule warning remains KI-1130. |
| GUEST-PASS | F1648-ext4-home-final-deactivation | Linux-shaped proc magic-link/nsfs ownership and final home deactivation | The proc inode now retains weak task identity; only the followed nsfs object owns the concrete namespace. The focused mount-tree regression failed with the former strong proc owner and passed after repair. A normal ARM GNOME boot reached graphical.target, unmounted home, completed shutdown and exited QEMU0. Offline home e2fsck returns0 with clean state and both needs_recovery/orphan_present clear. [Evidence](F1648-ext4-home-final-deactivation.md) | KI-1037 closed. Crash/power-cut coverage and performance remain separate matrix work. |

External tools are required; neither missing tools nor mkfs failure silently pass. Images are deleted on success or test panic. Existing CrashDisk reused without adding another device implementation. Log `/home/nd/ai/ext4-current/C1595-shutdown-media.log`:2 passed,0 failed,2 unrelated cases filtered; no full suite or production rebuild.

## Owning paths through lookup, mutation and exit

| Status | Branch | Contract | Evidence | Remaining scope |
|---|---|---|---|---|
| NATIVE-PASS | B3668-owning-vfs-paths | VfsPath retains mount and logical dentry; File identity derives from its actual pin; detached paths remain usable | Sourceb665e00cf+b25a65af0;57 focused passes:42 mount/pivot/expiry/open/path,2 filesystem-context remap/exit,1 watch admission,1 proc exit view,4 ext4 mount/media and7 cwd | No full-suite rerun or upstream coverage-count increase |
| NATIVE-PASS | B3668-owning-vfs-paths | Root/pwd release before task terminal notification; shared fs survives individual exit and zombie observers retain no fs | Missing-exit_fs control fails with retained cwd/root; real live/direct terminal publishers pass after repair; nullable snapshots handle proc/KCMP/helper use | Caller contract remains unlocked sleepable task context; module kthread callbacks must return without locks |
| GUEST-PASS | B3668-owning-vfs-paths | Same3 syscall cases on Linux, Oxide x86 and Oxide ARM: detached cwd/dirfd, child-only cwd, detached readonly create/chmod/fchmod | Independent owning-path-lifecycle.py; both guests4GiB/2CPU verified through QMP, both release builds pass, native GPU captures show GNOME and Nautilus at `/` | No1:1 speed claim; ARM default GTK console selection KI-1019 remains separate from native GPU proof |
| PARTIAL | B3668-owning-vfs-paths | Final shutdown and retained-media verification | x86 power_s5/QEMU0; root/home read-only e2fsck0, but old root not-clean/home needs_recovery. ARM reaches final pl011 shutdown815.947s, launcher143 (KI-1025); checker4 on both disks | Same6 root/31 home zero-dtime inode IDs and bitmap diagnostics; home directory count153/151 becomes156/154, discrepancy remains2. No repairs; KI-1036/1037 remain open |

Negative numeric-relookup control fails ESTALE after detachment, proving the userspace-facing owned lookup entry reaches the repaired owner. Final source restored before release builds. x86 release2m11s, ARM2m23s; these build durations and KVM/TCG guest differences are not comparable syscall-performance measurements. Preserved global lint debt remains55 above-baseline keys with no new increases (KI-0021). Inherited oversized Rust files did not grow.

Artifacts under `/home/nd/ai/ext4-current`: B3668-{x86,arm}-paths-probe.{json,log}, {x86,arm}-vm-config.json, kernel SHA256s, final build logs, native target logs, native GPU desktop/root screenshots, checker/header logs and arm-persistence-delta.json. Serial logs: x86_64-20261130-113942.log and aarch64-20261130-114211.log. ARM final poweroff remains unqualified, without attributing signal143 to a sender.

Nine deleted-branch claims were reconciled to already-merged repairs, with source ancestry and recorded named controls; this is metadata correction, not nine newly implemented fixes. See scratch/B3668-ledger-reconciliation.md. KI-1004 lacks the original single-writer control on the surviving publication contract; KI-1007 still has unmigrated shared-metadata before-image/last-writer rollback. Both remain OPEN with claims released. Separate discovered gaps: overlay persistent layer paths KI-1075, unopened-file teardown KI-1076, devpts peer detach ownership KI-1079, ARM integration wall time KI-1080.
