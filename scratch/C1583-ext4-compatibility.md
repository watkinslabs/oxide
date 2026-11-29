# ext4 compatibility

Linux comparison revision `4f069ab1ec243e6b60dc438772905855c60774e8`. Filesystem test suite revision `d07dca72d2455f4ba8c660ad4c008541ccccb707`. Local kernel reference 7.2-rc4. Compare the pinned test inputs and expected results before crediting an existing Oxide test.

| Status | Branch | Exclusive owner | Write scope | Verification |
|---|---|---|---|---|
| Active | C1583 | Integration | Directory hashes, short symlink eviction, coverage inventory, issue ledger | Focused hash vectors and one integrated ext4 suite per candidate |
| Active | C1583 | Timestamp | Inode timestamp codec, special-file creation and hard-link times | Focused raw encoding and decoding cases |
| Active | C1583 | Allocator | Allocation/free tests, extent-tree replacement, ZERO_RANGE and sparse growth | Focused allocation tests with filesystem geometry recorded |
| Active | C1583 | Guest harness | Guest tooling, mount identity and procfs OOM adjustment | Same named tests on disposable Linux and Oxide guest filesystems, retain pass/fail/skip and raw results |
| Verifying | B3631 | Integration | Reused directory blocks and reclaimed extent roots | Hosted suite and built kernel artifacts shared with guest owners |
| Verifying | B3632 | Trace | Traced process events and return to userspace | Focused trace tests and combined guest candidate |
| Verifying | C1582 | Performance | Matched guest startup and pathname benchmark | One paired run with the combined kernel |

## Coverage inventory

Registrations include parameterized and config-conditional tests. The count describes the upstream source inventory. A port needs its own result and a control capable of failing. Black-box guest tests and hosted ports have separate evidence.

| Status | Branch | Test area | Upstream registrations | Evidence |
|---|---|---|---:|---|
| Open | C1583 | balloc | 29 | Unmapped. |
| Open | C1583 | block_validity | 17 | Unmapped. |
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

## Reproducible runs

Generate the case-by-case TSV with `python3 tools/conformance/ext4-kunit-inventory.py /path/to/linux/fs/ext4`. Eight registrations have direct mappings, two use a different cluster geometry, and 340 await comparison. An unmapped case can overlap existing hosted coverage.

Run `cargo test --no-fail-fast -p ext4 --features hosted -- --test-threads=2` with TMPDIR on a filesystem large enough for the boot-image fixtures. The final ext4 hosted suite passed 965 tests with nine ignored.

The paired guest runner uses a pinned fstests checkout, one prepared guest root, fresh disk copies, identical named cases and independent guest results. See the usage in `tools/conformance/fstests/prepare.sh` and `run.sh`. The initial Fedora Linux comparison passed ext4/001, generic/360 and generic/423. After mount source discovery was fixed, the first Oxide comparison ran all three and failed all three. It exposed unwritten-extent and bitmap errors, unreclaimed short symlinks, procfs truncating-open behavior and missing inode timestamps.

The corrected x86 guest passed all three original cases with their post-test filesystem checks. The partial-page ZERO_RANGE case originally returned 128 stale bytes through the page cache after the underlying filesystem had zeroed the range. The additional Linux reference pair ext4/043 and ext4/044 verifies seconds and nanoseconds on 128-byte and 256-byte inode formats.

The Oxide timestamp pair passed ext4/043. The first ext4/044 run failed on filesystem I/O before timestamp assertions. Retained images showed zeroed root-directory and journal blocks. A control with lazy inode-table initialization disabled on the previous filesystem preserved the newly formatted filesystem. Additional controls showed an extent flag on a newly allocated legacy-format inode and a missing ext3 mount type. KI-0949 through KI-0951 track those mechanisms.

## Verified cross-kernel cases

Both x86 kernels passed ext4/001 (zero range), generic/360 (long symlink), generic/423 (statx), ext4/043 and ext4/044 (inode timestamp precision), generic/080 (shared mapped write times), and generic/141 (mapped reads at an offset). Seven passed, zero skips on both. Separate paired fixtures use the same upstream tests, goldens and initial disks for each kernel. The shared-write path first failed on Oxide while the mapped-read control passed. After repair both passed, including on the final ext4 ownership build.

On the reformatted device the root-directory, journal-superblock and indirect blocks remained intact through a six-second wait with normal lazy initialization. Linux e2fsck accepted the final Oxide image. File stat, fstat, newfstatat, and statx agreed with mountinfo on the ext3 filesystem and its bind alias (253:16) and on procfs, sysfs and tmpfs mounts.

A separate ordinary repeated-mount control remains red under KI-0954. Oxide constructs the filesystem before superblock reuse. A second mount of a live writable device increases the on-disk mount count and clears the journal recovery flag. The Linux control keeps the first count and recovery flag until last unmount. An offline check alone misses the discrepancy. Boot root and internal home mounts also have separate device-identity coverage under KI-0945.
