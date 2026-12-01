# F1651 ext4 inode-allocation integrity reconciliation

Date: 2026-12-01. Verified source: merged main `428f9aecf`.

KI-0368 recorded an `e2fsck` failure after four concurrent creators crossed
from an initialized inode group into a group carrying `EXT4_BG_INODE_UNINIT`.
The reported image had inode 13 disconnected after 496 successful creates.

The unchanged focused harness still exercises the production allocator and
namespace publishers across four distinct parent directories. Its start barrier
places all four threads in the allocation run concurrently; every successful
inode is read back, the transaction batch is committed, the mount is dropped,
and an external `e2fsck -fn` checks the unchanged image.

On current main:

- one diagnostic run created all 496 files and passed;
- ten additional focused repeats created all 496 files and passed;
- every run crossed the lazy inode-group boundary and completed with a clean
  external checker result;
- no production code was changed.

Command:

`cargo test -q -p ext4 --test ialloc_uninit_group_image concurrent_allocation_crossing_into_an_uninit_group_stays_consistent -- --test-threads=1`

Later inode-group ownership, canonical metadata, journal admission and prepared
publication repairs supersede the historical state. This reconciliation does
not assign a single fixing commit without a historical bisection, and it does
not replace the remaining allocator coverage in KI-0007.
