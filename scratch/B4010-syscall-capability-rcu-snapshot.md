# B4010 syscall capability RCU snapshot

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B4010-syscall-capability-rcu-snapshot | Claim KI-1953 and compare the slow admission cluster with Linux 7.2-rc4. | Seven >2x calls share capability/namespace admission before their hostile tuple returns `EINVAL`; control calls that reject flags first are about 1x. |
| TODO | B4010-syscall-capability-rcu-snapshot | Inventory credential and namespace publication/read lifetimes. | Every writer, cross-task reader, exit teardown, fork/clone, setns/unshare, capability and SELinux consumer is named before representation changes. |
| TODO | B4010-syscall-capability-rcu-snapshot | Add one immutable RCU-published admission snapshot using the repository's existing `RcuReadGuard`/`call_rcu` shape. | A read samples current user namespace, effective capabilities and SELinux subject identity coherently without a spinlock or Arc retain/drop; writers publish once and retire after grace period. |
| TODO | B4010-syscall-capability-rcu-snapshot | Borrow mount/UTS target namespace owners under the same read lifetime. | Common capability checks do not lock/clone/release task namespace owners; no second current-user-namespace acquisition on the equal-namespace arm. |
| TODO | B4010-syscall-capability-rcu-snapshot | Preserve Linux admission semantics and ordering. | Nested user namespace ancestry/creator rule, initial namespace `capable`, SELinux class selection, errno ordering and `PF_SUPERPRIV` accounting remain covered by positive-control tests. |
| TODO | B4010-syscall-capability-rcu-snapshot | Verify both targets and generated hot-path shape. | Hosted sched/nscg/syscalls controls pass; x86-64 and AArch64 target checks pass; disassembly contains one snapshot and no namespace spinlock/Arc refcount calls in the equal-owner path. |
| TODO | B4010-syscall-capability-rcu-snapshot | Measure the full 472-slot matrix against B4009 and pinned Linux. | One five-round boot, all 2,360 rows complete, no outcome/class changes, full distribution recorded; the seven-call cluster and all regressions reported. |
