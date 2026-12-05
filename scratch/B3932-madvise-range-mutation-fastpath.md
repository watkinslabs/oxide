# B3932 madvise range fast path

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| IN-PROGRESS | B3932-madvise-range-mutation-fastpath | Trace the measured one-page `MADV_DONTNEED` walk and ownership work against the reference. | Name every whole-address-space clone, temporary collection, range lookup, and lock transition; distinguish destructive advice from VMA-mutating advice. |
| TODO | B3932-madvise-range-mutation-fastpath | Walk stable live VMAs directly for destructive advice that does not change VMA metadata. | `MADV_DONTNEED` does not clone the complete VMA tree or build a temporary vector, preserves holes/locked mappings/error order, and has a red/green positive control. VMA-mutating advice retains safe write-lock ownership. |
| TODO | B3932-madvise-range-mutation-fastpath | Re-run the unchanged bounded syscall survey. | Five 20,000-call rounds report `madvise_dontneed` before/after and Linux ratio; all other medians remain regression context. |

Issue: KI-1662.
