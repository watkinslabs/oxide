# B3999 ext4 pwrite cost

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3999-ext4-pwrite-cost | Claim KI-1748 from current `main`. | One owner; B3987 pipe and B4000 Venus paths untouched. |
| IN-PROGRESS | B3999-ext4-pwrite-cost | Re-attribute the hot 4 KiB buffered `pwrite` path after B3963. | Matched current-main workload; call counts, exclusive phase costs, probe floor, and unmeasured remainder recorded. |
| TODO | B3999-ext4-pwrite-cost | Replace the largest demonstrated shared owner with the reference-shaped mechanism. | One canonical owner; no cache/fallback/second path; focused positive-control test. |
| TODO | B3999-ext4-pwrite-cost | Verify the candidate. | Same uninstrumented workload improves beyond run noise; `pread`, `gettid`, and syscall outcomes do not regress; x86_64+AArch64 production checks pass; one final boot only. |

Pinned baseline: `/home/nd/ai/perf/B3963-pwrite-mgtime`, 406.529 ns Oxide
versus 181.343 ns Linux. Current attribution begins from the owners recorded in
KI-1748; it does not assume their ordering survived later main changes.
