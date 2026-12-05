# B3930 syscall hot-path cost audit

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3930-syscall-hotpath-cost-audit | Count copies, allocations, index walks, lock transitions, and refcount operations along the measured hot syscall paths; distinguish syscall entry floor from subsystem work. | The 52.6 ns `gettid` median bounds entry/return overhead. Concrete subsystem costs: `pwrite64` repeated inode-cache/writeback-tree publication plus repeated page-index walks; zero-fd `poll` two waiter `Arc` allocations; `pread64` count-sized bounce allocation plus cache-to-bounce-to-user copy; one-iovec `writev` heap iovec import; socket send/receive owned payload materialization; `madvise` range mutation clones and temporary vectors. |
| DONE | B3930-syscall-hotpath-cost-audit | Remove redundant first-dirty publication, repeated resident page-cache index walks, and zero-timeout zero-fd poll waiter allocation. | Ext4 712/712 passes. Positive controls: unconditional dirty publication fails 3 != 1; forced poll waiter allocation fails 1 != 0. Both target checks pass. |
| DONE | B3930-syscall-hotpath-cost-audit | Re-run the unchanged bounded 16-operation survey. | Five 20,000-call rounds on the same 64 MiB image and survey source report all medians. `pwrite_4k` is 832.6 ns (1000.9 ns before, -16.8%; 4.59x Linux) and `poll_empty` is 109.9 ns (194.0 ns before, -43.4%; 1.46x Linux). Untouched operations shifted +3.4% to +11.9% together; normalized to `gettid`, the changed paths improve 24.5% and 49.3%. |

Issue: KI-1657.

The complete new medians in nanoseconds (ratio to the matched Linux run) are:
`gettid` 58.7 (1.35x), `getpid` 58.3 (1.36x), `getuid` 83.2 (1.95x),
`clock_gettime_syscall` 157.0 (2.22x), `newfstatat_fd` 195.9 (1.68x),
`newfstatat_path` 475.0 (1.92x), `openat_close` 1196.1 (2.74x),
`dup_close` 206.5 (1.79x), `pread_4k` 444.5 (3.35x), `pwrite_4k` 832.6
(4.59x), `writev_null` 215.3 (2.74x), `mmap_munmap_4k` 2094.5 (2.37x),
`mprotect_pair` 467.9 (1.26x), `madvise_dontneed` 477.9 (4.06x),
`sendmsg_recvmsg_256` 1427.6 (3.23x), and `poll_empty` 109.9 (1.46x).

Pinned inputs: survey source SHA-256
`32cc629210a156d6f4096f92666459f4669f99769f5789e7a68d3e70779672cd`, bounded
base-image SHA-256 `cbee874e0930a307122238ae8d225ca52d829609b1f80a9917eab8a3866bd94d`,
and measured kernel SHA-256
`9174703eb456038c77dafb19f60ad4a84631a0179e16786e9abbbab3e98bdc13`.
