# B3933 AF_UNIX payload copy

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3933-unix-payload-copy | Trace the measured socketpair stream send/receive against the reference. | Send already transfers the imported `Vec` into the queue. Receive allocated a second `Vec`, copied the queued chunk into it under the ring lock, dropped the lock, then copied that snapshot to userspace. The reference copies from its stable queued buffer directly into the caller iterator. |
| DONE | B3933-unix-payload-copy | Remove redundant owned-queue receive materialization. | Owned chunks now have stable shared ownership; receive clones only the chunk owner across unlocked usercopy and commits afterward. Multi-chunk ranges retain the snapshot path. Pointer-identity positive control failed with fallback forced and passed restored. AF_UNIX 153/158 passed; five unrelated SCM GC final-release failures reproduce on clean main and are tracked as KI-1665. Both target-gated architecture checks passed. |
| DONE | B3933-unix-payload-copy | Re-run the unchanged bounded syscall survey. | Five 20,000-call rounds: `sendmsg_recvmsg_256` 1448.019 -> 1415.013 ns (-2.3%), Linux 441.832 ns, ratio 3.28x -> 3.20x. Unrelated medians ranged -0.9% to +4.9% in the same run. |

Issue: KI-1661.

Artifact: `/home/nd/ai/perf/B3933-unix-payload`; kernel SHA-256 `62501263782233a3d5542a020154b168edb7b55c093ae35e8ce0e95527a10a65`; survey 80/80 records and `STAT_COST_DONE`.
