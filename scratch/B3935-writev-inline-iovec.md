# B3935 writev inline iovec

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3935-writev-inline-iovec | Trace the single-iovec `writev` path against the Linux reference and identify redundant work. | Inline storage for eight descriptors already exists on current main. The remaining non-socket path constructed `SendContext` (Landlock lock/clone), cloned the file, and ran three socket-owner probes before VFS dispatch; Linux sends it directly through `vfs_writev`/`do_iter_write`. |
| DONE | B3935-writev-inline-iovec | Bypass socket policy and owner classification for non-socket vectored writes without changing socket behavior. | Non-sockets now dispatch directly to `File::write_source`; socket behavior is unchanged. The construction-count control failed 1 != 0 with the socket branch forced and passed restored; writev shape tests pass 14/14; x86_64 and aarch64 target checks pass (only pre-existing KI-1656 warning). The final ARM smoke reached userspace and passed serial RX on attempt 1; the x86 survey boot reached `STAT_COST_DONE`. |
| DONE | B3935-writev-inline-iovec | Run the unchanged bounded syscall survey. | Five 20,000-call rounds: `writev_null` 215.947 -> 176.863 ns (-18.1%), Linux 78.605 ns, ratio 2.75x -> 2.25x. Normalized to `gettid`, the improvement is 16.7%. Unrelated medians ranged -1.8% to +6.1% in the single boot; the changed branch is exclusive to writev. |

Issue: KI-1660.

Artifact: `/home/nd/ai/perf/B3935-writev-nonsocket`; kernel SHA-256 `d10e2ccd4a8b9645209ae1d36de7f3bc017671596fa01b994acce3e329f2952b`; survey 80/80 records and `STAT_COST_DONE`.
