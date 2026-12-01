# B3657 memory-management lock graph

## Integrated candidate

The table traces the integrated branch based on `d18a309f9`. The original review below records what motivated each change. M denotes the owning address space’s mmap semaphore. P denotes its page-table spinlock.

| Normal entry | Locks and ownership | Completion boundary |
|---|---|---|
| Linux mprotect/pkey_mprotect and NT protection | M write covers validation, each VMA transition and the backend. The backend takes P to update installed leaves. VMA protection and key are authoritative for future faults. | P is released before flushing the affected mm. M remains held until the changed range, including a committed prefix on error, is invalidated. Untouched and identical leaves cause no flush. |
| Demand fault and private COW | Backing reads and page copies occur outside M/P. At publication M read stabilizes the mapping, then P protects the final slot check, install and accounting. COW retains its source through copying. | A lost installation releases its prospective reference. The guest may retry the faulting instruction. Swap reads have a slot pin across I/O. |
| mmap, split, merge, remap and fork | The VMA tree records each changed key and updates anonymous and file reverse indexes under their own short locks. Exact protection changes can update in place. | Each reverse owner publishes the old and new spans together. Visitors release the index lock before acquiring a target mapping guard. The owning object's page offset survives a split and relocation. |
| Truncate and last user exit | The file index yields an mm reference, VA and file offset. M read and then P revalidate the live file mapping before taking a leaf. Last-user exit drains M readers and detaches the tree under M write. | Truncate batches TLB invalidation before releasing references. The detached tree retains file backing owners until last-user table teardown finishes. |
| munmap and local or foreign discard | Validate the full unmap range under target M write. For each intersecting VMA, take its present or recognized software leaf from the explicit root under P. | P drops before invalidation. Both local and remote invalidation precede frame release. Only unmap detaches the VMA. Monitor completion occurs after M drops. |
| Anonymous reclaim | A live frame pin and reverse index provide candidates. Acquire one mmap writer per affected mm by sorted root, then try each P. Compare the complete alias set and refcounts before freezing writers. | Write protection and acknowledged invalidation bracket the byte snapshot. All locks drop for swap I/O. Publication revalidates aliases, permissions and bytes. Contention abandons this reclaim attempt. |
| userfaultfd COPY, CONTINUE, MOVE, WP and POISON | Prepare memory, page-table storage and monitor input before taking P. Resolve against the live registration under M, then P. Shmem fill also serializes inode index insertion with PTE publication. | Failed insertion releases the prospective page. Swapped-out shmem CONTINUE currently returns EAGAIN until another reader restores the index. |
| OOM scoring | Read per-mm RSS, swap and page-table counters. | Victim scoring avoids the previous P-to-M inversion and per-victim PTE scan. |

`debug-lockdep` records task-held guards and observed dependency edges in a shared class graph. Its mmap guard lasts through the protected operation, including time after the semaphore’s internal wait gate is unlocked. Checked try-lock acquisitions, IRQ usage, and scheduler runqueue handoff have separate handling. A clean workload covers only edges it exercises. The release configuration compiles out the debug graph.

The hosted integrated HAL/PMM/VMM run passed 940 tests with two ignored. Separate suites exercised lockdep, UFFD, OOM, reclaim, both NT and Linux protection entry paths, and reverse indexes. Guest and timing evidence belongs in the [integration record](B3657-mprotect-investigation.md).

A four-vCPU debug probe exposed a recursive kernfs child lock, MSI descriptor state used with hard IRQs enabled, and two locks acquired by softirqs. Capturing both conflicting source locations identified simplefb scanout and the block completion slot. Kernfs now publishes one binding per tree, MSI descriptor accesses save IRQ state, and the two softirq-facing locks disable bottom halves. The subsequent debug probe ran 100 protection changes with zero lockdep diagnostics. This probe preceded the C5 ELF stack owner change.

## Task MM handoff (B3664)

| Entry | Critical section | Sleepable completion |
|---|---|---|
| Normal or fatal process exit | Local IRQs are masked while the task clears its MM slot under `mm_pin_lock`, releases that lock and parks a structural root reference on the same CPU. | With IRQs enabled and the pin lock released, the dying task puts its MM user reference. On the final user this retires mappings and releases mapped files before parent notification. |
| Exec | The exec writer masks local IRQs across root activation, CPU residency updates and the MM slot swap. The displaced user reference remains with the caller. | The commit releases its exec writer before putting that reference. The retired VMA tree survives removal of the user translations and drops outside the mmap semaphore. |

## Baseline review

## 1

Scope: mprotect, fault publication, reverse mapping, reclaim, truncate, fork, address-space lifetime, TLB invalidation. Main baseline d18a309f9; experimental worktree B3657-mprotect-cost has uncommitted changes. Linux reference version 7.2-rc4. This is an evidence and migration map, not an assertion that the complete kernel lock graph is audited or that any draft is ready to merge. Working boot and GNOME are regression baselines.

Legend: M = address-space VMA read/write semaphore; P = address-space page-table lock; A = anonymous reverse-map chain spinlock; F = file reverse-map state lock. Arrow means the first lock remains held when the second is acquired. Existing lock classes, wait hooks and actual sleeping behavior require separate validation; the semaphore's short internal wait gate is not the same lifetime as its read/write guard.

## 2

| Status | Edge / operation | Evidence and consequence |
|---|---|---|
| Existing | P → M | `crates/kernel/mm-pmm/src/user_as/accounting.rs:54`: OOM accounting takes P then snapshots VMAs under M. |
| Existing | P → M | `crates/kernel/mm-pmm/src/user_as/pageout.rs:259`: reclaim rollback takes P then `account_swap_to_present_at` finds a VMA under M. |
| Existing | P → M | `crates/kernel/mm-pmm/src/user_as/foreign.rs:168` → `address_space/ops.rs:163`: truncate takes P, calls `tear_file_page_if`, takes M while P remains held; gather finishes in P scope. |
| Existing | M → A | `address_space/ops.rs:318`: VMA mutation under M detaches/attaches anonymous rmap edges under A. |
| Existing | A → M | `anon_vma.rs:92` holds A through callback; `mm-pmm/src/user_as/foreign.rs:465` calls pageout callback under A; `pageout.rs:106` calls `find_vma`, taking M. |
| Existing | M → F | `address_space/ops.rs:318` detaches/attaches file rmap while mutating VMAs under M. |
| Existing | F released before callback | `file_rmap.rs:181`: `walk_range` chooses candidate under F, drops F before entering mm. Do not add a fictitious F → P edge. |
| Draft | M → P | `address_space/ops/mprotect.rs:63` keeps write M while invoking transition; `mm-pmm/src/user_as/foreign.rs:341` takes P. Draft fault commit similarly takes read M then P. |

The existing M ↔ A cycle is a structural deadlock possibility. Adding draft M → P while P → M remains creates a second structural AB/BA possibility. Neither statement claims a production deadlock was observed. Example: CPU 0 holds M for mprotect and waits on P; CPU 1 holds P for OOM or truncation and waits on M. Separately, VMA mutation holding M waits on A while reclaim's callback holds A and waits on M. Resolve before shipping the draft.

## 3

Linux comparison: mmap locking protects VMA layout and access policy; page-table locks serialize leaf changes; rmap has its own synchronization and locking rules; TLB invalidation and freeing must follow architecture-specific ordering. Linux's documented MM order is a partial order, with special reclaim, rmap, fault, file and hugetlb paths; it is not one universal total sequence. Its protection operation holds mmap write protection across relevant VMA/PTE changes; faults use the appropriate mmap/VMA and PTE locking, with retry when locks are dropped. A same-value or absent PTE does not automatically require remote shootdown. Confirm the exact Linux version behavior per operation before coding; Oxide's single per-mm P lock is not automatically equivalent to Linux's finer-grained PTE locks.

Proposed working invariant, subject to complete caller audit: when a path needs both M and P, acquire M before P; never wait for M while holding P. Define a restricted reverse-map visitor contract. Linux stabilizes the VMA through its reverse-map interval index and permits eligible visitors to descend into PTE locking. Oxide must establish equivalent VMA and table lifetime before using that path. Its current anonymous spinlock visitor can enter the sleeping mapping semaphore and allocate. File truncation currently releases its index lock before visiting. Analyze file invalidation, rekey and visitation together before changing either walker. Do not impose M → A as a universal Linux rule: independently establish rmap/reclaim allowed orders and avoid acquiring M inside A if that creates a cycle. Define file backing, folio/page cache, swap, userfaultfd, scheduler and architecture ordering from their actual call graphs before freezing a global graph. Define whether and when P can be dropped before remote TLB acknowledgements and frame reuse; correctness takes priority over removing an IPI.

## 4

| State | Canonical ownership / audit |
|---|---|
| VMA layout, permissions and backing | AddressSpace VMA tree under M. Fault snapshots are temporary and must be revalidated across blocking work; pointer equality alone needs an ABA/lifetime analysis. |
| PTE and page-table lifetime | Owning AddressSpace and P; audit every writer including active/foreign roots, COW/fork, swap, huge pages, userfaultfd, teardown and architecture walkers. A helper cannot claim global serialization while paths bypass it. |
| Anonymous reverse mappings | AnonVma chain is an index of VMA relationships, not a second permission authority. `anon_vma.rs:70` calls attach idempotent but unconditionally pushes; detach removes one. Duplicate-call reachability and stale edges need tests and correction if confirmed. |
| File reverse mappings | FileRmap target index plus invalidation sequence coordinate file mappings and in-flight faults; these have distinct roles. Verify truncate, hole punch, writeback and fault/retry coherence and do not remove state merely because it is duplicated in name. |
| VMA splits | `rmap_resplit` scans the tree, detaches rmap edges, runs a fallible operation then reattaches. An error exits via `?` after detach; establish whether reachable and make failure atomic for all callers. Replace repeated full-tree work only after correctness and measurements. |
| TLB and CPU ownership | Target the mm whose root changed, snapshot appropriate CPUs, order leaf publication, local/remote invalidation, acknowledgement and deferred free. Audit active vs explicit-root helpers and x86/ARM independently. |
| Lifetime | `address_space/lifecycle.rs` separates final mm user, exit teardown and final root destruction. Verify concurrent references, reverse-map weak upgrades, CPU switch and final shootdown against all paths. |
| Accounting | PTE, RSS, swap, mapcount and frame references must follow successful transitions and rollback exactly once; no lock inversion through accounting lookups. |

## 5

Draft disposition: preserve the working tree for review, do not merge as-is. The following is an inventory of the current diff, not a promise to retain its approach. All affected production callers must migrate to one validated owner; no live mutation may silently use a no-op transition callback.

| Draft file | Role and required disposition |
|---|---|
| `crates/kernel/mm-vmm/src/address_space/ops/mprotect.rs` | VMA and PTE transaction callback; redesign after P → M callers are repaired and all entry points are classified. |
| `crates/kernel/mm-pmm/src/user_as/foreign.rs` | protection transition and shootdown; revalidate changed-PTE test, lock scope, mm/root and architecture behavior. |
| `crates/kernel/mm-pmm/src/user_as.rs` | exports for changed transition; reconcile with final owner. |
| `crates/kernel/mm-vmm/src/address_space/fault.rs` | fault integration; audit full call graph. |
| `crates/kernel/mm-vmm/src/address_space/fault/commit.rs` | VMA revalidation and serialized publication; prove identity, retry, leaf state, backing and reference semantics. |
| `crates/kernel/mm-vmm/src/address_space/fault/anon.rs` | anonymous fault publication; check COW and reverse mapping. |
| `crates/kernel/mm-vmm/src/address_space/fault/around.rs` | fault-around; check partial publication and cleanup. |
| `crates/kernel/mm-vmm/src/address_space/fault/device.rs` | device mapping; check nonstandard backing and lifetime. |
| `crates/kernel/mm-vmm/src/address_space/fault/file.rs` | file fault; check invalidate/truncate races and page-cache lifetime. |
| `crates/kernel/mm-vmm/src/address_space/fault/fill.rs` | fill path; check publication and cleanup. |
| `crates/kernel/mm-vmm/src/address_space/fault/huge.rs` | huge mapping path; check split, granularity and shootdown. |
| `crates/kernel/mm-vmm/src/address_space/fault/write.rs` | write/COW; check permissions and replacement races. |
| `crates/kernel/syscalls/src/010_mprotect.rs` | Linux syscall entry; preserve validation, errno, partial progress and canonical work function. |
| `crates/kernel/syscalls/src/nt_dispatch.rs` | NT entry; audit live vs construction-only callers. |
| `crates/kernel/exec/src/nt_memory.rs` | NT memory transition; reconcile with same mm owner while preserving ABI semantics. |
| `crates/kernel/exec/src/tests/nt_image_section.rs` | NT targeted regression tests. |
| `crates/kernel/mm-vmm/src/tests_pagecache.rs` | page-cache targeted regression tests. |
| `crates/kernel/mm-vmm/src/tests/mprotect_fault.rs` | untracked fault/protection race tests; expand beyond a single interleaving. |
| `crates/kernel/syscalls/src/syscost_phase.rs` | measurement phase boundaries; document scope and observer overhead. |
| `scratch/B3657-mprotect-investigation.md` | measurement findings; retain provenance. |
| `scratch/B3657-linux-mm-repair-plan.md` | existing design investigation; reconcile with this graph. |
| `scratch/B3657-mprotect-trials.csv` | measurement samples, not proof for later source revisions. |

Additional required edits are not yet fully enumerated: accounting, reclaim/rollback, truncate and anonymous rmap are confirmed affected; fork/COW, swap, userfaultfd, teardown, backing/page-cache locks, lock instrumentation and both architectures require complete call-graph review before exact edits are selected. `fork/cow.rs` contains page-table mutations and a shootdown; its synchronization has not been proven by this review. `MmapRwsem` holds its gate only briefly while its read/write guard persists: verify lock-dependency instrumentation covers the logical semaphore lifetime rather than assuming spinlock ranks cover it.

## 6

1. Preserve existing WIP and working boot; pin source revisions and baseline results. Complete caller inventory and formalize the MM lock graph, lock lifetimes, blocking and IRQ constraints. Establish lockdep coverage for sleepable M, A, F, P and cross-mm ordering.
2. Add targeted deterministic reproductions for M/P and M/A inversions and for the existing stale-permission fault race. Tests must use bounded synchronization and expose the actual production path, not reimplement it. Include failure/rollback and reference accounting.
3. Design and repair all affected existing inversions and rmap traversal under the chosen ownership model. Do not merely reverse a lock without proving callback lifetime, candidate revalidation and backing/teardown interactions. Review file/anon rmap mutation failure atomicity.
4. Reconcile fault and mprotect around the canonical owner, retire bypasses and duplicate decisions, then audit swap, COW, fork, huge pages, truncate, userfaultfd, NT and exit. Match Linux policy and error/partial-progress semantics at the same layer.
5. Run narrowly targeted hosted/concurrency tests per change, both-architecture builds and architecture-specific TLB tests. Integration: Linux comparison and lifecycle suite, then one final boot verification per repository policy; preserve boot and GNOME baseline. Test resident and absent PTEs, permission upgrades/downgrades, aliases, concurrent faults/unmap/remap/truncate/reclaim/fork/exit, failures and stale-TLB/refcount outcomes.
6. Re-run matched uninstrumented Linux/Oxide syscall benchmarks after correctness; capture source/binary hashes, CPU placement, sample distributions and per-stage costs. The earlier unfaulted mprotect pair measured roughly 16.4 us vs 344 ns; an earlier draft measured 1.46 us vs 358 ns. The current source is newer than the measured binary, so those numbers are not validation or measurements of this exact draft. No parity claim is established.

Open: full graph and all external blocking dependencies; exact lockdep mechanism; reproducibility and frequency of structural deadlocks; fault identity/ABA; whether detached rmap error is reachable; full live caller inventory; precise Linux version parity for every operation; full ext4 matrix and GNOME integration results. No production code was changed by this map.

## 7

Lock instrumentation finding: `crates/shared/sync/src/lockdep.rs` explicitly implements IRQ usage checking only, not Linux-style lock dependency graph or deadlock-cycle detection. `MmapRwsem` releases its internal spin gate before returning the long-lived read/write guard; those guards do not call lockdep acquisition/release. Therefore existing lockdep cannot be assumed to detect the M/P or M/A cycles above. Use one shared dependency graph keyed by lock class, with held-lock records attached to each task. Model sleepable lock lifetime, spinlocks, IRQ context, read/write modes, nested instances and task migration; specify recursion, instrumentation failure and debug-only overhead before implementation. Do not infer that static rank declarations alone provide runtime graph detection.

## Scheduler group retirement (B3664)

- Namespace unlink and membership/scheduler assignment share the cgroup membership writer; no cgroup-tree lock crosses scheduler callbacks.
- Task binding owns a logical group use through TaskFree. Metadata Arc observers never offline groups. A child owns ancestry through child entity retirement.
- Migration: membership writer → group-use acquisition → TaskPi → rq; displaced use releases after TaskPi/rq guards. Final retirement releases GROUPS before acquiring each rq.
- Cold CPU: GROUPS → exclusive private-rq reconciliation → GLOBALS publication; exclusive `get_mut` takes no rq lock. Ordinary group updates drop GROUPS before taking rq.
- Atomic final TaskFree transfers its existing use to RCU; detached callback batches run after RCU state/incoming guards. No second retirement queue or polling registry.

Namespace unlink can run under a VFS directory rwsem. Final physical group removal is always queued on the existing RCU callback path; IRQ-enabled caller context alone does not establish an unlocked caller. Child-to-parent physical removal stays in the deferred callback after each rq guard releases. RCU wait helpers can also help execute callbacks (KI-1058); normal cgroup/VFS/exit paths call neither helper.
