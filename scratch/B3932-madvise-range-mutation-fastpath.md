# B3932 madvise range fast path

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3932-madvise-range-mutation-fastpath | Trace the measured one-page `MADV_DONTNEED` walk and ownership work against the reference. | The syscall cloned the complete VMA tree into a vector, linearly found the range, then eviction reacquired the live tree write lock. The reference walks live VMAs and reserves write ownership for metadata mutation. |
| DONE | B3932-madvise-range-mutation-fastpath | Use the indexed live VMA for a contained destructive-advice range. | A contained `MADV_DONTNEED[_LOCKED]` clones one indexed VMA and directly evicts; boundary-spanning, hole, and metadata-mutating cases retain the general walker. Positive control returned `None`: focused test failed 0/1; restored test passed and the full shape suite passed 9/9. Both target-gated architecture checks passed. |
| DONE | B3932-madvise-range-mutation-fastpath | Re-run the unchanged bounded syscall survey. | Five 20,000-call rounds: `madvise_dontneed` 494.634 -> 237.244 ns (-52.0%), Linux 117.631 ns, ratio 4.20x -> 2.02x. Other medians changed -0.1% to -6.1%; no observed regression. |

Issue: KI-1662.

Artifact: `/home/nd/ai/perf/B3932-madvise-fastpath`; kernel SHA-256 `d217b397b34a464e7d52a0fb25f75288a43824bbb5840afec4e6b900d4d04e06`; survey 80/80 records and `STAT_COST_DONE`.
