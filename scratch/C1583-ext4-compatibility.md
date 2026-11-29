# ext4 compatibility

Linux comparison revision `4f069ab1ec243e6b60dc438772905855c60774e8`. Filesystem test suite revision `d07dca72d2455f4ba8c660ad4c008541ccccb707`. Local kernel reference 7.2-rc4. Compare the pinned test inputs and expected results before crediting an existing Oxide test.

## Verified coverage through B3640

| Population | Inventory | Oxide passes | Failures in this run | Ignored or pending |
|---|---:|---:|---:|---|
| Linux ext4 KUnit registrations | 350 across 23 objects | 11 direct, 5 adapted, 2 partial | 0 in the mapped hosted cases | 332 unmapped, 2 adapted geometries still need BIGALLOC |
| ext4-specific fstests | 71 | 5 | 1 | 65 unrun |
| Generic fstests candidates | 809 | 4 | 0 | 805 unrun, applicability unclassified |
| C1586 additional named hosted cases | 7 | 7 | 0 | 2 direct, 3 adapted, 2 partial |
| C1585 additional named hosted case | 1 | 1 | 0 | 13 geometry vectors, 3 failed before repair |
| C1583 hosted ext4 cases | 974 | 965 | 0 | 9 ignored |

Ten unchanged fstests ran on both guest kernels. Linux passed all ten. Oxide passed nine and failed one on the latest run of each named case, with zero skips. Linux KUnit provided the source inputs and expectations. Its native runner has no result in this comparison. The hosted suite includes the ports and additional Oxide regressions. Adding these populations would double-count coverage. The x86 release kernel used for the C1589 comparison has SHA-256 `4d69ba30812ed5d3775ef0b5e33e4f230075abdcebf722385f7923ed92c9282f`.

[Case-by-case matrix including the nine ignored tests](C1583-ext4-cases.csv) · [Matrix generator](../tools/conformance/ext4-matrix.py)

## Coverage inventory

Registrations include parameterized and config-conditional tests. The count describes the upstream source inventory. A port needs its own result and a control capable of failing. Black-box guest tests and hosted ports have separate evidence.

| Status | Branch | Test area | Upstream registrations | Evidence |
|---|---|---|---:|---|
| Open | C1583 | balloc | 29 | Unmapped. |
| Partial | C1586 | block_validity | 17 | Three direct, three adapted and two partial cases cover block bounds, zone layout and lifecycle, sparse references, and journal ownership. Nine remain unmapped. |
| Open | C1583 | dir | 6 | Unmapped. |
| Open | C1583 | extents | 34 | Unmapped. |
| Open | C1583 | extents_status | 33 | Unmapped. |
| Open | C1583 | fast_commit | 11 | Unmapped. |
| Open | C1583 | fsmap | 7 | Unmapped. |
| Partial | C1583 | hash | 7 | Five mapped cases cover 21 hash vectors, seed and signedness selection, folded names and opaque bytes. Invalid algorithm and keyless SipHash remain open. |
| Open | C1583 | ialloc | 28 | Unmapped. |
| Open | C1583 | indirect | 7 | Unmapped. |
| Open | C1583 | inline | 11 | Unmapped. |
| Active | C1583 | inode | 26 | Three mapped cases cover timestamp codecs and inode checksum fields on multiple slot formats. Special-file and hard-link timestamp semantics have separate image tests. |
| Open | C1583 | ioctl | 6 | Unmapped. |
| Active | C1583 | mballoc | 32 | Two adapted allocation/free cases at 1, 4 and 64 KiB blocks. Exact upstream geometry requires BIGALLOC (KI-0938). |
| Open | C1583 | migrate | 11 | Unmapped. |
| Open | C1583 | mmp | 6 | Unmapped. |
| Open | C1583 | move_extent | 6 | Unmapped. |
| Open | C1583 | namei | 15 | Unmapped. |
| Open | C1583 | orphan | 22 | Unmapped. |
| Open | C1583 | resize | 8 | Unmapped. |
| Open | C1583 | super | 12 | Unmapped. |
| Open | C1583 | sysfs | 5 | Unmapped. |
| Open | C1583 | xattr | 11 | Unmapped. |

23 upstream objects, 350 case registrations. Guest suite inventory contains 71 ext4-specific and 809 generic numbered tests. Applicability and prerequisites must be evaluated per test. A skip remains outside the pass count.

### Selecting the next guest cases

The case CSV now includes the upstream group tags and directly invoked prerequisite helpers for all 880 numbered guest tests. Among unrun ext4-specific cases, 34 of 65 carry the upstream quick tag and 46 directly call the scratch-device requirement. Among unrun generic cases, 646 of 805 carry the quick tag and 303 directly call the scratch-device requirement. These categories overlap. Use them to select batches with a shared fixture. Conditional checks, helper arguments and dependencies inside imported functions still need inspection before classifying a test as applicable or unsupported.

## Reproducible runs

Generate the case-by-case TSV with `python3 tools/conformance/ext4-kunit-inventory.py /path/to/linux/fs/ext4`. Eleven have direct mappings, five have adapted coverage, two have partial coverage and 332 await comparison. An unmapped case can overlap existing hosted coverage.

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

B3642 switched a live inode between journal and writeback modes on x86. The original C1589 kernel on the same input returned EOPNOTSUPP at the first `chattr +j`. B3642 completed twelve 4-MiB transitions and created `file.4` for the first full-disk write. The guest OOM killer ran, and its watchdog recorded zero context switches for 40 seconds. The run ended before producing xUnit results. Linux completed all 24 transitions. The matrix records **partial** for Oxide pending KI-0961. KI-0957 tracks the outstanding guest coverage.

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
| Discover and mount a block device | Four stat interfaces now agree with mountinfo on the secondary ext3 device and bind alias. Boot root still reports 0:1 and ext4 where Linux reports 253:0 and /dev/root. | Unify boot root and internal home with ordinary block identity (KI-0945). Audit pseudo superblock keys separately (KI-0946). |
| Mount an already-mounted device | C1583 reruns the disk constructor before looking up the live superblock. On first detach it clears the recovery flag of a still-writable filesystem. | KI-0954. B3633 serializes construction in the shared superblock registry. Fifteen focused tests passed. The B3633 x86 guest matched Linux through both detach operations, exposed the file via either mount, and passed offline e2fsck. Its first boot hit a pre-init fault before the case ran. |
| Read-only mount, remount and options | Source inspection found a writable default in first-time disk construction. Existing mount parameter gaps are recorded in KI-0094. | Compare disk writes on clean and dirty first-time read-only mounts, then RO/RW transitions, conflicting aliases and rejected options. |
| Allocate, grow, punch and reclaim | Regressions cover unwritten ranges, sparse growth, short symlink eviction, empty extent roots and obsolete extent-tree blocks. Two allocator ports use single-block clusters. | Match multi-block clusters, fragmented short allocation and boot-time block accounting (KI-0938, KI-0007, KI-0100, KI-0024). |
| Create, link, rename and unlink | Guest checks cover statx, times and symlink cleanup. Hosted tests cover signed and folded hashes. New directory block reuse was repaired on main. | Port directory, namei and orphan registrations. Verify open-unlinked files, rename and orphan recovery across forced restart. |
| Share buffered and mapped data | Reads could see stale bytes after disk zeroing. A read-first shared mapping could admit writes without recording modification time. Corrected paths pass zero-range and both mapped cases. Regular ext4 files attach the inode mapping. | Exercise truncate, concurrent writers, fsync and independent mappings. The separate fallback for files lacking an inode mapping has no observed double ownership on regular ext4. DAX still needs live validation (KI-0111). |
| Sync, journal and checkpoint | Offline e2fsck passed after the named x86 cases. Journal checkpoint throughput is tracked in KI-0303. | Verify fsync/fdatasync ordering, device flush and error propagation, cut power at commit/checkpoint boundaries, replay, then compare durable data and metadata with Linux. |
| Last unmount and device reuse | The old lazy initializer could overwrite a newly formatted device. The shared ext4 teardown now cancels and drains queued and active work. Three sampled metadata blocks survived reformat and a six-second wait. | Extend repeated detach/reformat under concurrent I/O and delayed writeback. Include failure halfway through mount and shutdown while references remain. |
| Persistent root, reboot and shutdown | Historical ledger records missing logs, EIO boots, repeated-boot damage and journal-enabled startup failures (KI-0005, KI-0017, KI-0022, KI-0023). These are outstanding reports, with no fresh reproduction rate in this run. | Boot the same persistent image repeatedly, retain pre/post checks and journal replay outcomes. Verify orderly poweroff separately from reaching a userspace prompt. |
| Cross-architecture kernel | The ARM release panicked on a deferred wake (KI-0955). CPU1 spun in the terminal panic loop while CPU0 was idle. A matched clean-main control and one repeat of the exact candidate each reached userspace and SysRq in 27 seconds. Both ignored the power button through the 10-second shutdown deadline. | B3634 commit bf1b2d8a3 corrects three reproducible wake-ownership interleavings. Seven targeted hosted checks passed. One repaired ARM SMP boot reached systemd and SysRq in 27 seconds. The power button still timed out. B3635 separately parked the panicked CPU with zero host CPU time in a two-second sample. ARM has no paired fstests result here. |

KI-0934 tracks the upstream comparison. KI-0033 tracks lookup performance. Use the case CSV to schedule one owner per previously unrun case with its prerequisites recorded before assigning a second workload.

## Regenerating the evidence table

Run the generator with the pinned Linux ext4 source directory, fstests checkout, complete Cargo test log and one text report per kernel and guest fixture. It reads numbered tests at the pinned fstests commit and rejects duplicate results for the same kernel and case.

```sh
python3 tools/conformance/ext4-matrix.py "$LINUX_EXT4" "$FSTESTS" "$HOSTED_LOG" "$REPORTS"/*-result.log --additional-hosted "$BOUNDS_LOG" --additional-hosted "$ZONE_LOG" --additional-hosted "$REFERENCE_LOG" --paired-retest B3637 "$LINUX_RETEST" "$OXIDE_RETEST" --paired-retest B3640 "$LINUX_026" "$OXIDE_026" --paired-retest B3642 "$LINUX_039" "$OXIDE_039" > scratch/C1583-ext4-cases.csv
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
