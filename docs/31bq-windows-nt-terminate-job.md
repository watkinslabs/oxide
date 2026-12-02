# Windows NT `NtTerminateJobObject`

Status: FROZEN

Date: 2026-12-01

## Contract

| Item | Rule |
|---|---|
| Service | `NtTerminateJobObject(job, status)`, selector 122; handle needs `JOB_OBJECT_TERMINATE` |
| Effect | nested jobs first, then each running member: its job accounting is released at once (no exit message from a terminating job; parents report the exit), then the process is killed with `status` latched as its group exit code; the job then signals |
| Caller inside | the caller is a member like any other and ends with `status` |
| Kill on close | closing the last handle of a job whose limits carry `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` terminates it with status 0 |

No Linux job-control state is repurposed. Windows PE execution is x86-64 only; AArch64 builds the same shared owner and selector ABI.
