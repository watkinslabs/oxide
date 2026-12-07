# B3999 ext4 pwrite cost

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3999-ext4-pwrite-cost | Claim KI-1748 from current `main`. | One owner; B3987 pipe and B4000 Venus paths untouched. |
| DONE | B3999-ext4-pwrite-cost | Re-attribute the hot 4 KiB buffered `pwrite` path after B3963. | Callgrind: copy 14.84%, delayed coverage 9.89%, page lock 8.93%, dirty publication 5.89%, invalidate-rwsem release 4.75%; artifact retained. |
| REJECTED | B3999-ext4-pwrite-cost | Use resident dirty bits before delayed-interval lookup. | Positive control red; candidate median 173 ns versus matched baseline 168 ns. |
| REJECTED | B3999-ext4-pwrite-cost | Skip rwsem wake-queue work without a queued writer. | Positive control red; candidate median 170 ns versus matched baseline 168 ns. |
| DONE | B3999-ext4-pwrite-cost | Preserve negative evidence and reroute KI-1748. | No code candidate survived repeated uninstrumented measurement; no production build or boot warranted. |

Pinned baseline: `/home/nd/ai/perf/B3963-pwrite-mgtime`, 406.529 ns Oxide
versus 181.343 ns Linux. Current attribution begins from the owners recorded in
KI-1748; it does not assume their ordering survived later main changes.
