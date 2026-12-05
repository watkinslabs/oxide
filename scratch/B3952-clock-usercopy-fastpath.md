# B3952 clock usercopy fast path

| Status | Item | Acceptance |
|---|---|---|
| DONE | Match Linux's timespec user-memory boundary | `clock_gettime`/`clock_getres` export one complete 16-byte timespec through `copy_to_user`; `clock_settime` imports one complete timespec through `copy_from_user`. The old writable/readable VMA preflight and two scalar usercopies are gone. |
| DONE | Verify clock semantics and both target architectures | Clock policy tests pass 13/13. The x86_64 and AArch64 target kernel checks pass. |
| DONE | Repeat the unchanged syscall survey | Five 20,000-call rounds on the pinned image and survey source reduced `clock_gettime_syscall` from 157.035 ns to 97.277 ns (-38.1%). Against the pinned Linux median of 70.747 ns, the ratio is 1.375x instead of 2.220x. Normalized to each Oxide boot's `gettid` median, clock-specific cost improved 41.0%. |

Issue: KI-1722.

Artifact: `/home/nd/ai/perf/B3952-clock-usercopy`; survey 80/80 records and
`STAT_COST_DONE`. Kernel SHA-256
`94e7beaec3e6215d952f474f40f6db9a28d1f1600b60ce06a40d2832ffaccc05`;
base image SHA-256
`cbee874e0930a307122238ae8d225ca52d829609b1f80a9917eab8a3866bd94d`;
survey source SHA-256
`32cc629210a156d6f4096f92666459f4669f99769f5789e7a68d3e70779672cd`.
