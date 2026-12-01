# F1653 fault-frame lifetime reconciliation

KI-1000 and KI-1002 described one obsolete ownership mechanism: synchronous
fault state was stored by CPU even though a demand-fault resolver may sleep and
resume the task on another CPU. The old x86 `LIVE[]`/`FrameGuard` path could
therefore restore a stack pointer into the original CPU after its task moved,
while the shared recursion guard could be pruned by an unrelated task.

Current main no longer contains that mechanism. Commit `d8d54f634` removed the
x86 saved-frame table and made exception entry pass its stack-owned `PtRegs`
directly through dispatch and return. `TaskCore::fault_reentry` is the sole
scheduled-task recursion owner. `fault_owner()` clones the current `Arc<Task>`
under local runqueue exclusion; the resulting guard retains that task across a
sleep and migration and retires the exact embedded record when the invocation
returns. CPU-indexed state remains only for pre-scheduler boot execution, when
there is no task that can migrate.

This is the Linux ownership shape rather than a fault-specific shadow stack.
Linux keeps `pt_regs` on the task kernel stack and calls `put_task_stack(prev)`
from `finish_task_switch()` only after a dead task is off-CPU. Oxide likewise
passes the entry frame in place and releases a dead task's kernel stack from
`oxide_finish_task_switch()` after the switch. The fault guard's retained task
reference makes the same lifetime explicit while its resolver can block.

Focused verification on F1653:

- `cargo test -q -p hal sleeping_fault_follows_task_across_workers_and_retires_on_destination`
  passed 1/1. The same task's active record is observed on another worker,
  another task has independent state, and retirement occurs on the destination.
- `cargo test -q -p hal active_record_pins_owner_until_it_is_retired` passed
  1/1. The guard keeps the task alive and releases the final reference on drop.
- A source scan found no `current_fault_frame`, `capture_current_fault_frame`,
  `restore_current_fault_frame`, fault-frame `LIVE[]`, or task `fault_frame`
  storage in current crates.

No production change is warranted. The fixing source is `d8d54f634`; this
branch reconciles the stale ledger and matrix entries without claiming a new
guest run or broader filesystem qualification.
