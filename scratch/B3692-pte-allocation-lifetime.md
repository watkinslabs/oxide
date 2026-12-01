# B3692 page-table allocation lifetime reconciliation

KI-1005 combined three failure-path defects exposed by ext4/039 pressure: an
explicit-root walker failure asserted instead of returning `ENOMEM`, page-table
frames were allocated and charged while a PTE lock was held, and failed fork
construction did not own the partially populated child root.

Commit `d8d54f634` already replaced all three mechanisms. Explicit-root
`MmuOps::map_at` consumes a caller-prepared spare and returns `WalkErr` on both
architectures. `hal::table_frames::with_spare` first attempts the locked walk,
allocates outside that attempt only when a table is missing, then retries and
frees an unused race-loser spare. Demand-fault and both fork builders translate
`AllocFailed` to `NoMem` and unwind their provisional frame/accounting owners.
`UnpublishedRoot` owns the new root from allocation until successful child
publication; its drop callback releases installed leaves, partial subordinate
tables, and the top-level frame after any construction error.

This has the reference ownership shape: prepare a page-table page before the
page-table lock, install it under the lock after rechecking that the slot is
still empty, free an unused spare after losing the race, and route failed child
construction through the normal mm teardown owners. There is no second
ext4-specific allocator, error policy, or failed-root registry.

Focused verification on B3692:

- `cargo test -q -p hal allocator_failure_after_installing_a_table_is_reported_once`
  passed 1/1 and preserves the already-linked table while returning allocation
  failure for the still-missing level.
- `cargo test -q -p hal another_installer_wins_while_the_spare_is_being_allocated`
  passed 1/1 and frees the prepared spare after the locked recheck loses.
- `cargo test -q -p vmm failed_page_table_install_releases_first_touch_frame_and_charge`
  passed 1/1 for allocation, structural-conflict, and huge-leaf errors.
- `cargo test -q -p vmm failed_fork_releases_partial_child_and_only_retains_installed_frames`
  passed 1/1 and verifies partial child leaves plus the root are released while
  only successfully installed source references remain retained.
- `cargo test -q -p vmm successful_root_transfer_defers_both_release_callbacks_to_the_mm`
  passed 1/1 and verifies successful publication transfers both cleanup owners
  to the address space.

No production change is warranted. The fixing source is `d8d54f634`; this
branch reconciles the stale ledger and matrix entry without claiming a new
ext4/039 guest run or broader memory-pressure qualification.
