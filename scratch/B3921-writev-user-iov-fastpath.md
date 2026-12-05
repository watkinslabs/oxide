# B3921 writev user-iovec fast path

| Status | Branch | Deliverable | Acceptance |
|---|---|---|---|
| DONE | `B3921-writev-user-iov-fastpath` | Linux-shaped VFS user-iovec source path; `/dev/null` consumes lengths without heap allocation or payload copy | Preserve writev import/error/accounting contracts; positive-control hosted coverage; both target checks; repeated matched guest comparison against B3657 |

| Status | Branch | Step | Focused check |
|---|---|---|---|
| DONE | `B3921-writev-user-iov-fastpath` | Add typed imported-source iterator at VFS boundary and route slot 20 through it | VFS and syscall-shape hosted tests |
| DONE | `B3921-writev-user-iov-fastpath` | Override discard-device iterator consumption without reading payload | Bad readable payload remains rejected at import; valid payload is not copied |
| MEASURED | `B3921-writev-user-iov-fastpath` | Verify target builds and matched performance | x86_64 + aarch64 target checks; repeated uninstrumented paired survey |

## Evidence

- Hosted: `devfs` null-source test passed and failed under the deliberate positive control that removed the discard override; `fs` syscall-shape 14/14, VFS vectored I/O 16/16, and VFS write-limit 4/4 passed.
- Targets: x86_64 and aarch64 `xtask kernel --check` passed. The full feature gate passed x86_64 and stopped on aarch64 only for the pre-existing NT warnings tracked by `KI-1521`.
- Performance: fresh bounded 64 MiB ext4 fixture; identical static survey binary; Q35/KVM, Haswell-v4, 4 vCPU, 4 GiB; five rotated 20,000-iteration rounds per guest. Median `writev(/dev/null, 256 B)` was 78.605 ns on Linux and 195.297 ns on Oxide (2.485x). The prior B3657 Oxide result was 516.80 ns (6.70x), so this reduces Oxide latency by 62.2%.
- Raw serial and survey outputs: `/home/nd/ai/perf/B3921-syscall-survey`.
- Hygiene: `git diff --check` and `tools/issues.sh --check` passed. The lint ratchet reports the unchanged pre-existing baseline tracked by `KI-0287`.
