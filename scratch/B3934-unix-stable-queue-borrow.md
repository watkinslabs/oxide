# B3934 AF_UNIX stable queue borrow

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3934-unix-stable-queue-borrow | Identify the allocation limiting B3933. | Every control-free stream send wraps the already-owned payload `Vec` in a separately allocated `Arc<Vec<u8>>`; B3933 measured only -2.3% despite removing the receive snapshot allocation and copy. |
| IN-PROGRESS | B3934-unix-stable-queue-borrow | Stabilize the original queued `Vec` through the receive transaction. | The receive gate owns all queue consumers and teardown; writers only append. Direct usercopy borrows the original allocation with no owner allocation, while fault rollback, partial consumption, OOB, shutdown, and release ordering remain covered by hosted tests and a red/green control. |
| TODO | B3934-unix-stable-queue-borrow | Re-run the unchanged bounded syscall survey. | Five 20,000-call rounds report `sendmsg_recvmsg_256` before/after and Linux ratio; all other medians remain regression context. |

Issue: KI-1674.
