# B3929 pwrite user-source fast path

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3929-pwrite-user-source-fastpath | Remove buffered `pwrite64` bounce allocation and double copy without resolving user faults under ext4 page/filesystem locks. | Fault-disabled usercopy falls through the architecture exception table; ext4 drops its locks, prefaults, and retries. Both target checks and focused hosted tests pass. |
| MEASURED | B3929-pwrite-user-source-fastpath | Re-measure the bounded syscall survey against the unchanged Linux fixture. | Five 20,000-call rounds: Oxide median 1000.925 ns versus prior Oxide 1053.681 ns (5.0% faster) and Linux 181.343 ns (5.52x). |

The remaining repeated-write cost is not attributed to this source-copy path. B3930 owns the separately measured dirty-page publication and resident page-index hot path.

Issue: KI-1654.
