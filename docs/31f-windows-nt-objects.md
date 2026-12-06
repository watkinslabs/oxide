# Windows NT object handles

FROZEN 2026-08-31. Dep:`01`,`02`,`06`,`13`,`31d`,`52`,`53`. Provides: process-local NT object identity, access masks, handle generations, and lifetime rules.

## 1 Contract

- An NT handle is separate from a Linux file descriptor.
- A handle resolves only in the owning process's table.
- A handle carries a granted access mask; callers cannot duplicate it with additional rights.
- Closing a handle removes it before releasing the referenced object.
- Reusing a slot changes its generation, so a stale handle never resolves a new object.
- Clone-threads share one table through `ThreadGroup`; forked processes receive a new table.
- Object references use `Arc` lifetime ownership; subsystem state owns the object identity and behavior.
- Namespace initialization publishes the permanent `\Windows\WindowStations` directory before interactive desktop attachment. Station creation still requires an existing directory parent; bootstrap uses the same canonical namespace and handle tables as later opens.
- Each object counts handles across all process tables, independently of transient `Arc` references. Successful insertion/duplication increments once; close and table destruction decrement once. Protected/stale closes and failed insertions do not change the count. Object queries report this shared count.
- Handle-count transitions and temporary-name unlink decisions serialize through the existing object namespace. Closing one process's last local handle cannot unlink an object still held by another process. Final global close unlinks temporary names; permanent names remain. Table destruction releases remaining handles outside its table lock.
- File objects retain the canonical `Arc<vfs::File>` open description; NT
  handles do not duplicate VFS cursor, backend, or lifetime state.
- File handle access masks are checked before every read/write; an existing
  handle with insufficient rights returns access denied rather than invalid
  handle.

## 2 Object kinds

| Kind | Initial owner |
|---|---|
| process, thread | `sched` |
| file, directory | `vfs` adapter |
| section | `exec`/VMM adapter |
| symbolic link | `sched` object namespace |
| event, semaphore, mutant, timer | native synchronization layer |
| completion port | I/O layer |
| token | security layer |

## 3 Tests

- object type and identity survive handle lookup;
- missing access rights fail lookup;
- close invalidates the old generation before slot reuse;
- duplicate rejects access escalation and preserves the object reference;
- the table is process-owned and is not the Linux fd table.
- the actual interactive launch station path bootstraps two process tables onto the same station/desktop; desktop HWND resolution and a desktop DC lease succeed, and closing temporary station handles preserves the permanent parent directory.
- a VFS-backed file handle preserves the shared open description through close;
  no second cursor or backend is created.
- create/open file requests use the existing parent resolver and VFS create/open
  path, preserving Linux permission and dentry publication rules.
- file metadata and cursor changes operate on the retained VFS inode/file
  description rather than shadow NT state.
- `FILE_DELETE_ON_CLOSE` is attached to the NT file object, so duplicate
  handles defer one deletion until their final object reference closes.
- `FileDispositionInformation` changes that same shared pending-delete state,
  rather than creating per-handle deletion flags.
- `NtDuplicateObject` supports same-access and reduced-access duplication,
  optional source closing, and preserves the shared object reference.
- directory handles retain the VFS readdir cursor while NT name records are
  packed into the caller's buffer.
- native object-directory traversal follows symbolic-link objects through the
  same case-insensitive namespace, retains suffix components, and rejects
  cycles or more than 32 substitutions; explicit symbolic-link opens retain
  the link object instead of following it.

## 4 Client ids

| Rule | Contract |
|---|---|
| Owner | `sched::nt_cid`: one table, one id space for processes (`ThreadGroup::nt_cid`) and threads (`Task::nt_cid`). Linux pid/tid stay Linux-only. |
| Shape | id = slot × 4; first id 32; low two bits always clear; a process and its main thread never share an id. |
| Lookup | low two bits ignored; typed — a thread id names no process and a process id names no thread (`STATUS_INVALID_CID`). |
| Lifetime | bound weakly to its object; freed at that object's final release, so it resolves while any handle, IRP or zombie references the object and never names a later one. |
| Reuse | freed slots queue FIFO; reused only when the table is full and ≥256 are free; else the table grows ×1.5 from 512. |
| Assignment | reserved before a TEB/PEB is built and bound to the task built after it; else assigned at NT-task publication or first use. |
| Boundary | every user-visible thread/process id (TEB, PEB, CLIENT_ID in/out, queries, enumeration, debug events, jobs, console, IRPs, GUI messages/hooks) passes through the owner; GUI state keys stay kernel tids, translated at the boundary. |
| View | `/proc/<pid>/nt` reports personality and the task's NT ids (`19`). |
