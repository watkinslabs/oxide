# B3934 AF_UNIX stable queue borrow

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3934-unix-stable-queue-borrow | Identify the allocation limiting B3933. | Every control-free stream send wraps the already-owned payload `Vec` in a separately allocated `Arc<Vec<u8>>`; B3933 measured only -2.3% despite removing the receive snapshot allocation and copy. |
| DONE | B3934-unix-stable-queue-borrow | Stabilize the original queued `Vec` through the receive transaction. | The receive gate now owns plain reads, peeks, OOB receive, transactional receive, final release, and unaccepted abort; writers only append. Direct usercopy borrows the original allocation with no owner allocation. Pointer-identity control failed with fallback forced and passed restored; receive 13/13 and shutdown 14/14 passed; a concurrent-release test proves teardown waits for the transaction. Both target-gated architecture checks passed. |
| TODO | B3934-unix-stable-queue-borrow | Re-run the unchanged bounded syscall survey. | Five 20,000-call rounds report `sendmsg_recvmsg_256` before/after and Linux ratio; all other medians remain regression context. |

Issue: KI-1674.
