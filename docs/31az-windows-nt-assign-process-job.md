# Windows NT Assign Process to Job

Status: FROZEN

Date: 2026-12-01

## Contract

| Item | Rule |
|---|---|
| Service | `NtAssignProcessToJobObject(job, process)`, selector 103 |
| Handle order | job (`JOB_OBJECT_ASSIGN_PROCESS`) before process (`PROCESS_SET_QUOTA \| PROCESS_TERMINATE`, or the current-process pseudo-handle); each reports invalid handle, then type mismatch, then access denied |
| Exiting process | `STATUS_PROCESS_IS_TERMINATING` |
| Already a member | no-op success |
| Nesting | a member may move only into a job whose parent chain holds its current job, or into a job that never held a process, which then nests beneath the current job; otherwise `STATUS_ACCESS_DENIED` |
| Counts | every job from the target up to (not including) the old job gains one active and one total process and posts `JOB_OBJECT_MSG_NEW_PROCESS` (pid) to its completion port |
| Creation | a new process joins the nearest job of its creator's chain lacking `SILENT_BREAKAWAY_OK` and not granting a requested breakaway (`BREAKAWAY_OK`), then each job of the `PS_ATTRIBUTE_JOB_LIST` handles (each needs `JOB_OBJECT_ASSIGN_PROCESS`); a breakaway request from a job permitting neither breakaway is `STATUS_ACCESS_DENIED` |
| Exit | the process leaves its chain: each job loses one active process, posts `JOB_OBJECT_MSG_EXIT_PROCESS` unless it is terminating, and `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO` when it empties |
| Membership test | `NtIsProcessInJob(process, job)`: process needs `PROCESS_QUERY_INFORMATION`; zero job asks for any job; a job answers for its nested jobs; `STATUS_PROCESS_IN_JOB` / `STATUS_PROCESS_NOT_IN_JOB` |

Membership is the thread group's job slot, written only by the job forest owner.
