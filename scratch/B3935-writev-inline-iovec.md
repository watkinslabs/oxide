# B3935 writev inline iovec

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| TODO | B3935-writev-inline-iovec | Trace the single-iovec `writev` path against the Linux reference and identify descriptor allocations/copies. | Record the exact call path and a positive control that exposes the redundant work. |
| TODO | B3935-writev-inline-iovec | Remove heap-backed descriptor handling from the one-entry fast path without changing multi-iovec behavior. | Focused syscall/VFS tests pass; the positive control fails before and passes after; x86_64 and aarch64 target checks pass. |
| TODO | B3935-writev-inline-iovec | Run the unchanged bounded syscall survey. | Five 20,000-call rounds record `writev_null` against the current B3934 baseline and Linux reference, with unrelated medians checked for regressions. |

Issue: KI-1660.
