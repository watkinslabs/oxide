# B3921 writev user-iovec fast path

| Status | Branch | Deliverable | Acceptance |
|---|---|---|---|
| IN-PROGRESS | `B3921-writev-user-iov-fastpath` | Linux-shaped VFS user-iovec source path; `/dev/null` consumes lengths without heap allocation or payload copy | Preserve writev import/error/accounting contracts; positive-control hosted coverage; both target checks; repeated matched guest comparison against B3657 |

| Status | Branch | Step | Focused check |
|---|---|---|---|
| IN-PROGRESS | `B3921-writev-user-iov-fastpath` | Add typed imported-source iterator at VFS boundary and route slot 20 through it | VFS and syscall-shape hosted tests |
| TODO | `B3921-writev-user-iov-fastpath` | Override discard-device iterator consumption without reading payload | Bad readable payload remains rejected at import; valid payload is not copied |
| TODO | `B3921-writev-user-iov-fastpath` | Verify target builds and matched performance | x86_64 + aarch64 target checks; repeated uninstrumented paired survey |
