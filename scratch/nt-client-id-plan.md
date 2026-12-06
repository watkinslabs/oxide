# NT client-id table (KI-1880, KI-1867 visibility) — F1688

| Status | Branch | Item |
|---|---|---|
| DONE | F1688-nt-client-id-table | owner `sched::nt_cid` (table + owner), lock class `NtClientIds`=198 |
| IN-PROGRESS | F1688-nt-client-id-table | migrate every NT-visible producer/consumer (below) |
| TODO | F1688-nt-client-id-table | `/proc/<pid>/nt` identity view (KI-1867) |
| TODO | F1688-nt-client-id-table | winetest ntdll+kernel32 before/after |

## Owner
- One table, one space: process ids on `ThreadGroup::nt_cid`, thread ids on `Task::nt_cid`.
- Allocation mirrors the reference server: id = slot*4, first slot 8 (first id 32), lookup ignores low 2 bits, FIFO free list, reuse only when table full and >=256 free, growth x1.5 from 512.
- Lifetime: entry holds `Weak` owner; id freed in `ClientId::drop` (final release of Task / ThreadGroup) — resolves while any handle/IRP/zombie references the object. Replaces registry `nt_retained` + `lookup_client_id` (deleted).
- Typed lookup: `lookup_thread` (thread ids only), `lookup_process` (process ids only) -> STATUS_INVALID_CID on mismatch (ntdll:rtl RtlQueryProcessDebugInformation(tid)).
- Assignment: `reserve()` before TEB build + `bind_*` (child process, NtCreateThreadEx); `assign_thread` at registry insert for NT tasks and at IRP requester; `thread_id(&Task)` lazy via registry Arc; `process_id(&Arc<ThreadGroup>)` lazy.
- Internal kernel keys (window owner_tid, hook owner, IoCancel, file locks) stay Linux tid/tgid; conversion only at the user boundary through `nt_cid` translation helpers.

## Callers (boundary)
| Dir | Site |
|---|---|
| out | TEB ClientId/RealClientId + PEB process group: nt_process_build/{exec,child}.rs, nt_thread_create.rs, nt_rtl/native_thread/lifecycle.rs |
| out | PS_ATTRIBUTE_CLIENT_ID: nt_thread_create.rs, nt_process_create.rs |
| in | NtOpenProcess/NtOpenThread: nt_process_handles.rs (+ nt_process_policy) |
| out | NtQueryInformationProcess basic (pid, parent), NtQueryInformationThread basic (ClientId): nt_info/* |
| out/in | SystemProcessInformation, SystemHandleInformation owner, SystemProcessIdInformation: nt_info/system_* |
| out/in | debug events AppClientId, NtDebugContinue: nt_debug_object.rs, sched nt_object/debug |
| in | NtAlertThreadByThreadId: nt_alert.rs |
| out | job process id list: nt_job.rs |
| out/in | condrv process list, bind pid: nt_condrv.rs |
| out | IRP client tid: sched nt_object/driver/pump.rs |
| out | GDI handle-table owner pid: nt_gdi/client.rs |
| out/in | window: GetWindowThreadProcessId/QueryWindow (imc.rs facts), hooks (SetWindowsHookEx tid, SetWinEventHook pid/tid, WinEvent thread), PostThreadMessage, AttachThreadInput, GetKeyboardLayout, EnumThreadWindows, BuildHimcList, DisableThreadIme, IMC thread query, GetThreadDesktop, WM_ACTIVATEAPP lparam |
| view | /proc/<pid>/nt (personality, NT pid/tid) |
