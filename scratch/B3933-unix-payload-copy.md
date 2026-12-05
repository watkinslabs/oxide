# B3933 AF_UNIX payload copy

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| IN-PROGRESS | B3933-unix-payload-copy | Trace the measured socketpair stream send/receive against the reference. | Name payload allocations, copies, queue ownership transfers, locks, and fault rollback on the exact 256-byte control-free workload. |
| TODO | B3933-unix-payload-copy | Remove redundant owned-queue receive materialization. | A control-free consuming receive copies the queued owned chunk directly to its destination with transactional rollback; peek, partial, ancillary, OOB, and wait semantics remain covered by hosted tests and a red/green positive control. |
| TODO | B3933-unix-payload-copy | Re-run the unchanged bounded syscall survey. | Five 20,000-call rounds report `sendmsg_recvmsg_256` before/after and Linux ratio; all other medians remain regression context. |

Issue: KI-1661.
