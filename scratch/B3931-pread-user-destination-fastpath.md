# B3931 pread user-destination fast path

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| IN-PROGRESS | B3931-pread-user-destination-fastpath | Trace buffered `pread64` ownership, fault, and partial-read semantics against the reference before changing the copy path. | Name every allocation and full-buffer movement in the measured 4 KiB resident-page path; encode the required partial-fault behavior in tests. |
| TODO | B3931-pread-user-destination-fastpath | Replace the count-sized bounce allocation and cache-to-bounce-to-user copies with an atomic user-destination read sink. | The resident buffered-read path copies page-cache bytes to userspace once, performs no count-sized allocation, and preserves EOF, offset, and partial-fault behavior. Positive control proves the focused test fails without the direct path. |
| TODO | B3931-pread-user-destination-fastpath | Re-run the unchanged bounded syscall survey. | Five 20,000-call rounds report `pread_4k` before/after and Linux ratio; all other operation medians are retained as regression context. |

Issue: KI-1659.
