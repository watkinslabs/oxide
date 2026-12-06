# B3969 AF_UNIX shared dependency cost

## Executed shape

The 256-byte survey pair imports one payload allocation, transfers that allocation into one
AF_UNIX stream record, copies directly from the record into the receive iovec, and retires the
record. The remaining fixed work included repeated mutable-kind classification, peer recovery
through `file -> inode -> i_private -> Any`, receive timestamp reads, and readiness publication
even when no poll or fasync observer existed.

## Changes

- Retain the immutable socket security class at construction instead of locking protocol state
  on every AF_UNIX send and receive.
- Publish the queue's weak typed socket together with its canonical weak file at bind time. Peer
  credential and wake paths no longer redo VFS type recovery; SCM GC and signal ownership keep
  the same file association.
- Once an un-timestamped socket has recorded Linux's zero pre-enable marker, later receives do
  not read the realtime clock only to repeat a failed compare-exchange.
- Use the Linux `waitqueue_active()` shape: when both poll and fasync lists are inactive, a
  readiness notification returns before the diagnostic generation RMW. Subscription races are
  safe because linking re-checks readiness.

## Measurement

Pinned workload and inputs match B3967: 80 survey rows per boot, KVM Haswell-v4, four vCPUs,
host CPUs 2-5, the same 64 MiB base image and syscall-survey source. Four old/new boot pairs were
interleaved, each from a fresh copy of the base image.

| shape | 20-round median normalized to gettid | absolute median |
|---|---:|---:|
| B3967 record-owned payload | 20.237x | 1181.3 ns |
| B3969 shared-dependency fast paths | 19.748x | 1134.8 ns |

The normalized reduction is 2.4%. Against the pinned Linux median of 441.832 ns, the candidate is
2.57x. Single-boot results varied enough to hide a change this size, so the conclusion uses only
the interleaved aggregate.

Artifacts: `/home/nd/ai/perf/B3969-unobserved-wake`.

## Verification

Focused socket-security, AF_UNIX registry/stream, and VFS poll-subscriber suites pass. Both
production architectures build. The package-wide net gate remains blocked by the existing
KI-0076 vsock timer-list hang; the serialized SCM-GC group reproduces the same five
final-release failures on untouched branch base `82e996f1b` (KI-1665/KI-1710), while all 14
other GC cases pass.
