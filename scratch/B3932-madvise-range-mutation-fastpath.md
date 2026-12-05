# B3932 madvise range fast path

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3932-madvise-range-mutation-fastpath | Trace the measured one-page `MADV_DONTNEED` walk and ownership work against the reference. | The syscall cloned the complete VMA tree into a vector, linearly found the range, then eviction reacquired the live tree write lock. The reference walks live VMAs and reserves write ownership for metadata mutation. |
| DONE | B3932-madvise-range-mutation-fastpath | Use the indexed live VMA for a contained destructive-advice range. | A contained `MADV_DONTNEED[_LOCKED]` clones one indexed VMA and directly evicts; boundary-spanning, hole, and metadata-mutating cases retain the general walker. Positive control returned `None`: focused test failed 0/1; restored test passed and the full shape suite passed 9/9. Both target-gated architecture checks passed. |
| TODO | B3932-madvise-range-mutation-fastpath | Re-run the unchanged bounded syscall survey. | Five 20,000-call rounds report `madvise_dontneed` before/after and Linux ratio; all other medians remain regression context. |

Issue: KI-1662.
