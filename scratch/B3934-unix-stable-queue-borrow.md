# B3934 AF_UNIX stable queue borrow

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3934-unix-stable-queue-borrow | Identify the allocation limiting B3933. | Every control-free stream send wraps the already-owned payload `Vec` in a separately allocated `Arc<Vec<u8>>`; B3933 measured only -2.3% despite removing the receive snapshot allocation and copy. |
| DONE | B3934-unix-stable-queue-borrow | Stabilize the original queued `Vec` through the receive transaction. | The receive gate now owns plain reads, peeks, OOB receive, transactional receive, final release, and unaccepted abort; writers only append. Direct usercopy borrows the original allocation with no owner allocation. Pointer-identity control failed with fallback forced and passed restored; receive 13/13 and shutdown 14/14 passed; a concurrent-release test proves teardown waits for the transaction. Both target-gated architecture checks passed. |
| DONE | B3934-unix-stable-queue-borrow | Re-run the unchanged bounded syscall survey. | Five 20,000-call rounds: `sendmsg_recvmsg_256` 1415.013 -> 1375.137 ns (-2.8%), Linux 441.832 ns, ratio 3.20x -> 3.11x. Unrelated medians ranged -3.7% to +2.7%; mmap, pwrite, writev, and mprotect were within 0.04%. |

Issue: KI-1676.

Artifact: `/home/nd/ai/perf/B3934-unix-stable-borrow`; kernel SHA-256 `1e7a97d2d18f7cd46889510dfa395b5a3350ce254674ce63029b501ed0aed0f3`; survey 80/80 records and `STAT_COST_DONE`.
