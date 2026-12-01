# B3696 VFS security-hook lock reconciliation

KI-0379 recorded two VFS adapters whose temporary-expression lifetime kept a
rank-40 hook-registry spinlock held while invoking the selected security
callback. The inode-instantiation callback can enter SELinux label resolution,
filesystem `getxattr` and ext4 metadata I/O; the anonymous-inode callback can
also run policy work. Neither operation is legal under a spinlock with
preemption and interrupts excluded.

Commit `1ad581db5` already repaired both adapters. Each copies the static
function pointer while holding the short registry lock, releases the guard,
then invokes the callback. The callback receives the same dentry/inode
arguments at the same VFS publication boundary; no second hook list, deferred
worker or filesystem-specific bypass was introduced. The security crate's
multi-LSM dispatcher independently follows the same rule by cloning its
ordered provider list before calling providers.

This matches the Linux contract: `security_d_instantiate` and
`security_inode_init_security_anon` dispatch LSM hooks without retaining a VFS
registry spinlock, and hook bodies may perform allocation, policy lookup and
filesystem operations. Oxide retains a tiny registration lock only because
its crate boundary installs the dispatcher dynamically; that lock protects
pointer publication, not callback execution.

Focused verification on B3696:

- `cargo test -q -p vfs hook_registry -- --test-threads=1` passed 2/2. Each
  callback successfully `try_lock`s its own registry, directly proving the
  outer VFS lock was released.
- The broader `selinux_label_attribute` target initially failed because its
  hosted fixture loaded policy and installed filesystem adapters without first
  starting the ordered multi-LSM framework. In that state SELinux has no hook
  position, so provider registration is correctly refused and the test was
  exercising an empty dispatcher.
- B3696 initializes that framework once through the same `security::init`
  boundary used by kernel boot. `cargo test -q -p fs --test
  selinux_label_attribute -- --test-threads=1` then passed 6/6, including
  genfs labeling through the instantiated dentry path and secure-anonymous
  inode class/SID publication.

The production fixing source is `1ad581db5`. B3696 changes only the hosted
fixture setup and the ledger/matrix evidence; it does not add another security
state owner or alter production callback order.
