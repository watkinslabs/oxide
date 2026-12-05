# B3930 syscall hot-path cost audit

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| IN PROGRESS | B3930-syscall-hotpath-cost-audit | Count copies, allocations, index walks, lock transitions, and refcount operations along the measured hot syscall paths; distinguish syscall entry floor from subsystem work. | A per-operation cost map names production call sites and identifies the first shared removable costs; no conclusion rests on source grep alone. |
| TODO | B3930-syscall-hotpath-cost-audit | Remove redundant first-dirty publication and repeated resident page-cache index walks, matching the reference's first-dirty transition and single indexed page-cache lookup. | Hosted transition/concurrency tests and positive controls prove dirty accounting, writeback visibility, reclaim safety, and hit/miss behavior. |
| TODO | B3930-syscall-hotpath-cost-audit | Re-run the unchanged bounded 16-operation survey. | Five 20,000-call rounds report every median and Linux ratio; improvements and regressions are both reported. |

Issue: KI-1657.
