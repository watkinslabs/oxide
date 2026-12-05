# B3933 AF_UNIX payload copy

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3933-unix-payload-copy | Trace the measured socketpair stream send/receive against the reference. | Send already transfers the imported `Vec` into the queue. Receive allocated a second `Vec`, copied the queued chunk into it under the ring lock, dropped the lock, then copied that snapshot to userspace. The reference copies from its stable queued buffer directly into the caller iterator. |
| DONE | B3933-unix-payload-copy | Remove redundant owned-queue receive materialization. | Owned chunks now have stable shared ownership; receive clones only the chunk owner across unlocked usercopy and commits afterward. Multi-chunk ranges retain the snapshot path. Pointer-identity positive control failed with fallback forced and passed restored. AF_UNIX 153/158 passed; five unrelated SCM GC final-release failures reproduce on clean main and are tracked as KI-1665. Both target-gated architecture checks passed. |
| TODO | B3933-unix-payload-copy | Re-run the unchanged bounded syscall survey. | Five 20,000-call rounds report `sendmsg_recvmsg_256` before/after and Linux ratio; all other medians remain regression context. |

Issue: KI-1661.
