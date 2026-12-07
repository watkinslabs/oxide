# B4011 single-allocation file description

| Status | Branch | Item | Acceptance |
|---|---|---|---|
| DONE | B4011-single-allocation-file-ref | Replace the split `Arc<FileHandle>` + `Arc<File>` owner with one stable allocation. | The allocator regression observes exactly one steady-state `File::new` allocation. |
| DONE | B4011-single-allocation-file-ref | Migrate every file owner, weak lookup, deferred final put, and VMA retention path. | x86_64 and aarch64 production kernels compile; VMM 520/520 and focused file/fd/final-put tests pass. |
| DONE | B4011-single-allocation-file-ref | Measure the complete syscall-number matrix once. | One pinned Q35/KVM boot emitted all 2,360 rows and `MATRIX_DONE`; no outcome/class changes. |

The canonical owner now contains the open description, logical `f_count`
boundary, weak-expiry state, and deferred-work link in one allocation. Final
put transfers that allocation to process-context release without moving the
description. `vm_file` retains the same owner through a type-erased raw-owner
arm rather than allocating an adapter.

The allocation test passed with one allocation, failed with two after a
deliberate extra `Arc` was inserted, then passed again after restoration.
Lifetime coverage includes final-put weak expiry, synchronous close, socket-BH
release, and VMA clone/last-fragment release.

The pinned full matrix moved from B4010's 1.2538x to 1.2426x Linux median.
`pipe` moved 2396.578 to 1692.678 ns (-29.37%), or 2.8688x Linux. Pipe's five
rounds remain variable (1558.952-2527.213 ns), so the structural allocation
proof is definitive while the full measured pipe delta is directional. No
allocated comparable row regressed by 10%; the all-row median change versus
B4010 was -0.69%. Artifacts are in
`/home/nd/ai/perf/B4011-single-allocation-file-ref`.
