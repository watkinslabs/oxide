# B3695 ext4 page-fill integrity reconciliation

KI-0313, KI-0314 and KI-0315 are successive observations of one historical
file-fault investigation, not three current mechanisms.

KI-0313 identified a real split authority: VFS `i_size`, the ext4 file-data
hint and the frame store's private size could be published independently. A
fault bounded its request with the first value while the backing clamped the
read with the third, producing a fatal mid-file short fill. Commit
`7043f88ef` introduced the single `publish_size`/`publish_size_max` boundary
used by write, truncate, fallocate and metadata refresh. The current boundary
publishes one admitted value to all three readers. It does not weaken the
fault's short-read check or suppress SIGBUS for a genuine failed file fill.

KI-0314 was an intermediate diagnosis that the remaining failure was another
clean short read. Commit `3002e40a0` added `filled`, `err` and `desync` to the
fatal record and disproved that diagnosis across four boots: every occurrence
was `filled=0 err=1 desync=0`. KI-0315 therefore superseded KI-0314 with the
actual error-returning fill class. The older row was omitted from the master
routing as superseded but was never archived; B3695 repairs that ledger error.

The next discriminator, commit `3072105c9`, corrected the earlier assumption
that device-read failures had been excluded: the experiment's helper had no
failure print in those builds. The failing leg was `run-read`. KI-0316 then
recorded the complete chain from an undelivered virtio-block completion through
ext4 `BlockIo` and the file-fault `EIO` to SIGBUS. The queue could become
`pending=0 deferred>0 free>0`: deferred dispatch ran only from a completion,
but no request was in flight to produce that completion.

Commit `aa3b6eade` repaired that block-layer owner. Ext4 submits through the
canonical owned-request helper and waits for its completion without inventing
a filesystem timeout or converting a scheduling delay to media `EIO`.
Virtio-block restarts deferred work at submission and when the synchronous
turn releases, in addition to completion-driven drainage. This is the Linux
shape: insert a request and run the hardware queue immediately; completion
wakes the synchronous waiter. There is no ext4 retry, error suppression or
second filesystem queue.

The later stale extent-root desktop failure was a separate real defect tracked
and closed as KI-0974. B3695 ran its extent-leaf reuse regression while testing
the alternative attribution and it passed, but does not use that independent
repair as evidence for the B2693/B2695 chain.

Focused verification on B3695:

- `frame_coherency_image::multipage_frame_read_matches_path_helper_and_source_b240`
  passed and checks a multi-page frame-store fill against the ordinary path
  reader and source bytes.
- `cache_truncate_publication_image` passed 5/5, covering resident-page
  invalidation, tail zeroing and size publication across truncate/growth.
- The virtio-block `lost_wakeup` selection passed 9/9, including deferred
  dispatch on turn release and completion drainage without a new used entry.
- The block `submit_wait` selection could not compile because current main's
  unrelated `devbridge/tests.rs` still passes `Arc<Inode>` to an API that now
  requires `InodeHold`; no B3695 source touched that pre-existing failure.
- Current production-source x86 and ARM graphical logs plus both B3694 x86
  ext4 mutation/cleanup logs contain no `SHORT-FILE-FAULT`, `FILL-ERR`,
  `frame-ptr-none` or `SIZE-DESYNC` record.

No production change is warranted. The fixing sources are `7043f88ef` for the
size-publication split and `aa3b6eade` for the dead deferred block queue;
`3002e40a0` is the evidence that supersedes KI-0314's clean-short-read theory
and `3072105c9` corrects the false block-read exclusion.
This reconciliation does not claim that true media errors can no longer reach
SIGBUS, nor does it claim exhaustive power-cut or memory-pressure coverage.
