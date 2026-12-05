# B3930 syscall hot-path cost audit

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B3930-syscall-hotpath-cost-audit | Count copies, allocations, index walks, lock transitions, and refcount operations along the measured hot syscall paths; distinguish syscall entry floor from subsystem work. | The 52.6 ns `gettid` median bounds entry/return overhead. Concrete subsystem costs: `pwrite64` repeated inode-cache/writeback-tree publication plus repeated page-index walks; zero-fd `poll` two waiter `Arc` allocations; `pread64` count-sized bounce allocation plus cache-to-bounce-to-user copy; one-iovec `writev` heap iovec import; socket send/receive owned payload materialization; `madvise` range mutation clones and temporary vectors. |
| DONE | B3930-syscall-hotpath-cost-audit | Remove redundant first-dirty publication, repeated resident page-cache index walks, and zero-timeout zero-fd poll waiter allocation. | Ext4 712/712 passes. Positive controls: unconditional dirty publication fails 3 != 1; forced poll waiter allocation fails 1 != 0. Both target checks pass. |
| TODO | B3930-syscall-hotpath-cost-audit | Re-run the unchanged bounded 16-operation survey. | Five 20,000-call rounds report every median and Linux ratio; improvements and regressions are both reported. |

Issue: KI-1657.
