# B3935 writev inline iovec

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3935-writev-inline-iovec | Trace the single-iovec `writev` path against the Linux reference and identify redundant work. | Inline storage for eight descriptors already exists on current main. The remaining non-socket path constructed `SendContext` (Landlock lock/clone), cloned the file, and ran three socket-owner probes before VFS dispatch; Linux sends it directly through `vfs_writev`/`do_iter_write`. |
| DONE | B3935-writev-inline-iovec | Bypass socket policy and owner classification for non-socket vectored writes without changing socket behavior. | Non-sockets now dispatch directly to `File::write_source`; socket behavior is unchanged. The construction-count control failed 1 != 0 with the socket branch forced and passed restored; writev shape tests pass 14/14; x86_64 and aarch64 target checks pass (only pre-existing KI-1656 warning). |
| TODO | B3935-writev-inline-iovec | Run the unchanged bounded syscall survey. | Five 20,000-call rounds record `writev_null` against the current B3934 baseline and Linux reference, with unrelated medians checked for regressions. |

Issue: KI-1660.
