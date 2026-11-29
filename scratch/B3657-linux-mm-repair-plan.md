# B3657 Linux-aligned memory protection repair plan

Reference inspected: Linux 7.2-rc4. The local reference is an unpacked tree without Git metadata. Its Makefile SHA-256 is 54963440d32e414f84c435e1f6cf5c618ecd7521b3f0b3717cc5e75d996f0713. The inspected protection, fault and reverse-map sources have SHA-256 values 79083647ff1f763c7e131d3ceba4bd9b313f9106e8d9a6b8a519acbf2a984906, 66ca63c474019fcdbc7f560623e55e71876ad6ee76aab44923de172eb099f4e1 and 5689cbd37f82e49308c991714d87d7f2b95e1cffca75e06b8d6ec51efb669461, respectively. Linux benchmark control is separately identified in B3656.

[Current implementation and guest results](B3657-mprotect-investigation.md) · [Integrated lock graph](B3657-mm-lock-graph.md)

## Intended outcome

The address space owns each live protection operation. Fault, reclaim and truncate retain operation-specific lifetime contracts at the shared VMA and page-table boundaries. All production entry points use that ownership contract. The mapping lock is acquired before the page-table lock where both are needed. Backing I/O, allocation and remote invalidation follow their reference lifetime and lock constraints. Semantics, concurrent behavior and performance are verified through userspace on x86-64 and ARM64.

## Evidence and scope

| Status | Branch | Finding | Evidence and unresolved work |
|---|---|---|---|
| Reproduced | B3657-mprotect-cost | A first-touch fault can publish writable permissions after a protection change. | The deterministic hosted reproducer in B3657-mprotect-fault-race.patch fails against merged main. Verify COW, file, huge-page, swap and userfault variants individually. |
| Confirmed in code | B3657-mprotect-cost | Mapping changes and PTE rewrites happen under separate lock lifetimes. | The syscall receives VMA transition steps and rewrites leaves after the VMA guard is released. |
| Confirmed in code | B3657-mprotect-cost | OOM accounting uses page-table then mapping lock order. Reclaim rollback also accesses mapping accounting while holding the page-table lock. | A mapping-then-PTE transaction conflicts with these callers. Construct and test a complete lock graph before changing ordering. |
| Confirmed in code | B3657-mprotect-cost | Live Linux and NT protection routes do not share a page-table transition. | Classify loader construction, reservation/commit and live changes by reachable behavior. Move every live caller onto the same owner and prove coverage. |
| Measured | B3657-mprotect-cost | The untouched-page protection benchmark pays for remote invalidation with no present leaf rewritten. | B3656 measured 16,437 ns per pair versus Linux 344 ns. A draft measured about 1,460 ns per pair. It remains unmerged and its latest revision has not been fully verified. |
| Confirmed in code | B3657-mprotect-cost | VMA overlap counting, reverse-map rekeying and range changes repeat tree scans and allocate vectors. | Attribute each part before redesign. Preserve reverse-map edges, lifetimes, partial failure semantics and all callers. |
| Needs reproduction | B3657-mprotect-cost | Swap restoration and reclaim rollback may use stale protection snapshots across I/O. | Create deterministic tests; include swapoff, aborted reclaim and concurrent mapping changes. |
| Needs audit | B3657-mprotect-cost | Global boot address-space fallback and task-owned address space coexist. | Trace production reachability and lifetime before treating them as duplicate authority. Check explicit-root TLB target ownership. |

VMA permissions, page-table leaves, TLB entries and reverse-map indexes have different responsibilities and lifetimes. Mapping snapshots and outcome vectors are transient observations, and require lifetime and revalidation rules. Identify duplicate *decisions* or independently maintained authoritative state by tracing every caller before removal.

## Contract to implement

1. AddressSpace owns the mapping semaphore, mapping lifetime and operation boundaries. Page-table mutation uses the existing page-table owner. One documented lock graph covers mapping, reverse map, page table, backing/page-cache and reclaim locks, including I/O and callback boundaries.
2. A live protection transition keeps the required mapping ownership from validation through VMA changes, PTE updates and completion of necessary TLB invalidation. Preserve per-VMA error ordering and committed-prefix behavior.
3. A fault either retains the applicable mapping ownership or, after it releases that ownership for I/O, retries/revalidates against the current mapping and backing before it publishes. Final leaf validation and publication share page-table serialization. Released frames, references, accounting and retries have explicit owners.
4. COW, file, anonymous, huge-page, device, swap and userfault paths must publish against current permissions and the expected leaf. Reclaim and truncate require stable reverse mappings, target-mm lifetime and PTE serialization. Their visitors must avoid blocking on the mmap semaphore while holding an inner lock. Indexes and cached snapshots cannot override current mapping state. Preserve COW and shared-write semantics.
5. A TLB gather records actual transitions and their affected ranges, then completes the required local and remote invalidation before the relevant operation returns or a frame is reused. The address space whose PTEs changed supplies the CPU residency set. Untouched ranges and unchanged permissions follow verified reference behavior.
6. The VMA and reverse-map indexes are updated as one transaction, including failed or partial operations. Use existing canonical indexes and bounded range walks. Any added state has a named owner, lifetime, invalidation rule and reason grounded in a demonstrated requirement.
7. Linux and NT live-protection entry points converge on this operation. A loader-only path is retained only after proving its address space is not live and has no relevant present leaves. Eliminate superseded paths once all callers migrate.

## Execution and verification gates

| Status | Branch | Gate | Required evidence |
|---|---|---|---|
| Open | B3657-mprotect-cost | Reconcile the draft | Compare every dirty change against this contract; map all readers, writers, lock order, callback contexts, retries, failure cleanup and teardown. Retain, rework or discard each change with a reason. Do not merge the draft as it stands. |
| Open | B3657-mprotect-cost | Establish lock graph | Inventory mapping, reverse-map, page-table, backing/page-cache, swap and reclaim lock acquisition. Add deterministic inversion and fault-versus-protect tests that fail on old behavior. Check allocation, sleep and IPI wait contexts. |
| Open | B3657-mprotect-cost | Unify mapping and PTE transaction | Implement the canonical owner and migrate live entry points. Verify unchanged flags, holes, multiple VMAs, partial application, pkeys, COW, shared mapping and failed allocation/error ordering against matched Linux controls. |
| Open | B3657-mprotect-cost | Fault and restoration | Cover absent and present pages, first-touch and COW, file/anonymous/huge, swap-in and swapoff, userfault, reclaim success and rollback, unmap/remap and reuse. Include in-flight I/O and a stale snapshot. Verify both results and reference/accounting cleanup. |
| Open | B3657-mprotect-cost | TLB and reverse maps | Verify untouched, unchanged, upgraded and downgraded leaves, mixed ranges and split/merge. Exercise remote CPU access and fault/reclaim/teardown races on both architectures. Check reverse-map edges on success and every failure. |
| Open | B3657-mprotect-cost | Performance | Re-run the exact uninstrumented B3656 workload with pinned inputs and two or more interleaved boots on each kernel. Measure absent and resident pages, unchanged permissions, range sizes, multiple VMAs and concurrent workers. Record exclusive function costs, counts, probe overhead and unexplained time before choosing the next optimization. Retain KI-0970 until 1:1 is demonstrated for the stated workloads. |
| Open | B3657-mprotect-cost | Integration | Run focused harnesses while editing. Integrate, then run both architecture builds and guest checks, relevant upstream memory-management tests and matched Linux controls. Preserve failures and skips as separate results. Verify the actual merged revision and publish measured artifacts. |

No performance result alone closes the ownership, lifetime or lock-order gates. No individual unit test stands in for an exercised production userspace path. The experimental worktree and its artifacts remain preserved for reconciliation.

## Design review against the pinned reference

Verdict: the VMA-before-PTE order on the live protection path and the requirement to validate faults at publication are supported. Implementation approval remains open for the following decisions. The accompanying [lock map](B3657-mm-lock-graph.md) identifies the existing reverse edges.

| Operation | Required correction and acceptance evidence |
|---|---|
| Lockdep | Maintain a shared dependency graph for lock classes and task-local held locks across migration. Two tasks that separately exercise opposite exclusive orders must report a cycle without hanging. Verify compatible shared-reader nesting, IRQ usage, and recording of mmap guard lifetime across the internal wait gate. Integrate with existing instrumentation. Lockdep establishes observed dependencies, with separate tests for unexercised paths and state invariants. |
| Reclaim and truncate | The reference protects anonymous traversal with a locked folio and the anon reverse-map read semaphore, and file truncation traverses under the file mapping interval read lock. Define exactly which owner stabilizes membership, VMA fields and page-table lifetime for each Oxide visitor. Prove a split, detach or final mm user exit during traversal cannot produce a missed revocation or stale publication. A structural Arc survives last-user leaf teardown. |
| Fault retry | Give stale VMA, stale backing, a winning leaf and allocation failure explicit caller outcomes. Trace resource release and retry from the architecture entry. Require eventual correct publication or the expected fault result after a retry. The existing first-touch test allows an absent leaf and a successful handler return. |
| Protection walk | The reference validates and applies each VMA in sequence. The draft reserves a vector and invokes later validation hooks before applying earlier changes. Process each VMA in order and verify an injected split/allocation failure on the first and second VMAs, hook order, committed prefix and rmap integrity. |
| TLB | The draft marks every present 4 KiB leaf changed before replacing it, then uses the current mm for remote targets. Bind gather to the impacted mm, preserve architecture-specific descriptor and invalidation rules, and distinguish absent, identical and changed translations. Verify huge and software leaves separately. Measure actual invalidations as well as syscall time. |
| Reclaim rollback | Original flags are derived from the VMA and retained across I/O. A VMA that permits writing can cover a hardware read-only COW leaf, and equal physical frames do not establish unchanged permissions. Validate preexisting leaf state, concurrent permission changes, rollback ownership and exact accounting when conversion aborts. |
| OOM scoring | The reference computes badness from RSS, swap entries and page-table bytes. Oxide apportions shared pages by mapcount during victim scoring. Record the policy difference separately from lock repair. Verify the existing accounting counters and shared-mapping victim ordering before adopting reference scoring. Changing a victim-selection policy requires explicit tests independent of boot success. |

Order of delivery: establish the failing invariants and visitor lifetime rules, repair confirmed reverse edges, then enable the protection and fault changes with targeted acceptance tests. Implement shared lockdep coverage alongside those repairs. Verify the integrated revisions on x86-64 and ARM64, exercise the working desktop, then publish matched measurements. A clean boot, a passing hosted race case and a clean lockdep run answer different questions.

Review verification: current B3657 worktree based on d18a309f9, hosted x86-64 VMM mprotect_fault filter, 2 passed, 478 filtered. Both tests use the hosted MMU and call the VMA protection helper. They exercise stale-permission decisions and omit the guest syscall, PMM rewrite, hardware TLB and remote CPU path. Prior boot and benchmark artifacts correspond to earlier builds.
