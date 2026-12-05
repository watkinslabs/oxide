# B3931 pread user-destination fast path

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3931-pread-user-destination-fastpath | Trace buffered `pread64` ownership, fault, and partial-read semantics against the reference before changing the copy path. | The old resident path allocates `Vec(cnt)`, copies page cache to the vector, then copies the vector to userspace. The reference copies cache folios to the destination iterator and returns a successful prefix when a later destination byte faults; the focused test now pins that partial-read contract. |
| DONE | B3931-pread-user-destination-fastpath | Replace the count-sized bounce allocation and cache-to-bounce-to-user copies with a user-destination read sink. | `ReadDestination` lets ext4 copy locked cache bytes directly with no-fault usercopy; a fault releases the cache lock, prefaults the writable destination, and retries, avoiding same-page recursion. Generic and direct-I/O backends retain their bounce fallback. The seven focused tests and all 712 ext4 tests pass. Forcing the generic dispatcher makes the direct-path assertion fail 0 != 1; restored dispatch passes. Both target checks pass. |
| TODO | B3931-pread-user-destination-fastpath | Re-run the unchanged bounded syscall survey. | Five 20,000-call rounds report `pread_4k` before/after and Linux ratio; all other operation medians are retained as regression context. |

Issue: KI-1659.
