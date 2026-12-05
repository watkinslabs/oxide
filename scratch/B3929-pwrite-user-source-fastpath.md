# B3929 pwrite user-source fast path

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| IN PROGRESS | B3929-pwrite-user-source-fastpath | Remove buffered `pwrite64` bounce allocation and double copy without resolving user faults under ext4 page/filesystem locks. | Fault-disabled usercopy falls through the architecture exception table; ext4 drops its locks, prefaults, and retries. Both target checks and focused hosted tests pass. |
| TODO | B3929-pwrite-user-source-fastpath | Re-measure the bounded syscall survey against the unchanged Linux fixture. | Five repeated uninstrumented medians; report absolute ns and ratio, with no correctness regression. |

Issue: KI-1654.
