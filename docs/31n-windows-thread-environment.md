# Windows thread environment

FROZEN 2026-12-01. Dep:`31fd`,`01`,`02`,`06`,`13`,`31b`,`31l`,`31m`,`52`,`53`. Provides: same-task native libc attachment and per-thread TEB allocation.

## 1 Contract

- The PEB and process parameters remain process-owned by the initial NT environment.
- Every `NtCreateThreadEx` child receives a distinct private TEB page in the shared address space.
- TEB self pointer, PEB pointer, process ID, thread ID, and TLS pointer are initialized before publication.
- x86-64 user GS base identifies TEB; FS remains libc-owned. AArch64 x18 identifies TEB; TPIDR_EL0 remains libc-owned. TEB is never a replacement native thread pointer.
- TEB mapping failure rolls back the user stack and leaves no runnable child.

## 2 Native factory

- Native ELF bootstrap registers factory and return entries in the existing process callback owner after source-built NTDLL attachment; no server or second registry.
- Raw NT create calls the registered native factory as a `31fd` `Routine` level on its creator and answers the status the factory returns through `NtCallbackReturn`. The factory uses libc pthread creation; that clone Task is the sole child identity throughout preparation, attachment, publication and exit.
- Linux task publication required by pthread creation precedes NT handle publication. Preparing child executes native initialization only; failure returns through libc cleanup without PE entry. This refines `31l§1` for native ELF processes.
- Child preparation allocates private Windows stack/TEB on its existing mm, records task-owned PEB/TID and preserves libc TLS, robust-list and child-clear-TID ownership.
- Child reports ready only after source-built `wine_oxide_attach_thread` succeeds. Creator publishes NT handle and initial suspend count after readiness; child enters PE only after successful publication. Initial suspension parks at the ENTER return checkpoint before the first PE instruction, never inside preparation or the publication gate; no libc mutex is held across the gate. Raw create completes once the child ends its native start (ENTER, or exit): a context request then reads and writes its startup record.
- Native start: a thread the native side starts (every clone of an NT task until ENTER, the initial thread until `START`) is held by no NT suspension, own or process, and its wakes are not deferred; the suspension holds it at its next return to user mode after. System work (a creation for another process, a context request) runs with its native callbacks under the same rule, so a creation in a process whose threads are all suspended completes without a resume. A thread still in its native start runs no creation for another process.
- Failed attachment or handle writeback joins the pthread. Successful pthreads release libc resources through normal pthread return. TEB/Windows-stack mappings remain Task-owned until canonical kernel exit after libc TLS teardown; NTDLL's private pthread key cannot outlive its borrowed TEB.
- Enter saves the child's native continuation on its canonical Task. PE return and NT termination restore that continuation and return through libc; terminal kernel exit releases Windows mappings. Forced termination skips Windows callbacks; kernel never fabricates NPTL state or invokes libc from a raw child.
- Forced termination is consumed at return-to-user before suspension when interrupted PC belongs to a registered PE and no native factory callback level is active. Native ELF execution completes before consuming termination, preserving libc lock/cleanup ownership. Explicit PE-return consumes queued termination too. Kernel process destruction remains authoritative for fatal process-wide teardown; native cleanup is not run on a different Task.
- System thread (`PsCreateSystemThread`, the `ntdll.so` export): op `CREATE_SYSTEM` runs the same factory admission, preparation, attachment and publication; PREPARE answers its native start and parameter; ENTER saves the continuation and answers `ENTERED_NATIVE`, and the child runs the start on its own pthread stack, never entering PE. Body return ends with status 1; `PsTerminateSystemThread(status)` is RETURN; a queued termination is consumed only at a PE PC, as above. Handle access maps like `NtCreateThreadEx`'s; never created suspended.
- The Unix side of NTDLL issues each system service as the runtime ordinal its PE stub issues, under the native ordinal tag `0x4e54_0001` with the stub's argument layout; `ntdll.so` never needs a Wine server (`tools/wine-unix-ntdll-check.py` gates the shipped imports).
- A system thread is absent from `NtGetNextThread`, the process thread list and `ThreadAmILastThread`; APC queueing and context get/set on it answer `STATUS_ACCESS_DENIED`; it runs no user-mode callbacks (`31fd§7`).
- Private `NtQueryVirtualMemory` class `1006`, version `3`, carries factory registration, child prepare/ready, creator publication/completion, child enter/return/release, system-thread creation and the initial thread's `START` (thunk, stack pointer, startup record in the start-entry form). Its operations validate process ownership and task-owned creation phase before mutation.

## 3 Tests

- two thread environments in one address space have distinct bases;
- all published TEB pointers and IDs match the requested process/thread identity;
- x86-64 and AArch64 kernel checks compile the same publication path;
- the normal Windows compatibility suite includes the environment allocator tests.
- Native factory tests exercise real pthread TLS, same TID at preparation/attachment/entry, failed attachment rollback, suspended publication and native return cleanup; a system child passes the same gate and enters its native start.
