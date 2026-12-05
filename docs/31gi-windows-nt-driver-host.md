# Windows NT driver host and I/O request packets

FROZEN 2026-12-03. Dep:`01`,`02`,`06`,`31d`,`31f`,`31fy`,`31g`,`31ab`,`52`,`53`. Provides: device manager, driver-owned devices, IRP queue and completion, kernel-object pointer map.

## 1 Shape

Kernel drivers (`.sys`) run in a user-mode driver host process (`winedevice.exe` + the shipped `ntoskrnl.exe`). The kernel is the host's object server: it owns every device the host creates, turns file I/O on those devices into I/O request packets (IRPs) queued to the host, and completes the caller when the host answers. Windows runs the same dispatch in kernel mode; the queue is the boundary that moves it to a process.

| Responsibility | Owner |
|---|---|
| device manager, device, device file, IRP state; queue order; kernel-object map | `sched::nt_object::driver` (ungated, hosted-tested) |
| server-request decode/encode for the host | `syscalls::nt_wine_unix::device` |
| caller-side submit, wait, overlapped delivery, cancel | `syscalls::nt_driver_io` |
| overlapped completion order (IOSB, APC/port, event) | `syscalls::nt_io_report` (shared with `31fy`) |
| cancel scope (thread / process / IOSB) | `sched::nt_object::IoCancel` (shared with `31fy`) |
| `\Device\MountPointManager` | kernel `nt_mount_mgr` only (§7) |

## 2 Objects

| Object | NT type name | Waitable | Lifetime |
|---|---|---|---|
| device manager | `` (none) | signalled while its queue is non-empty | destroyed at last handle close: owned map refs drop, every device deleted, every unfinished IRP fails `STATUS_FILE_DELETED` |
| device | `Device` | no | named in the object namespace while its manager owns it; delete unlinks the name at once and fails its files' IRPs `STATUS_FILE_DELETED` |
| device file | `File` | no | one per open; last handle close queues one CLOSE IRP |
| IRP | `` (none) | no | queued → dispatched → answered → finished; finished exactly once |

- A device keeps a weak link to its manager; the manager owns its devices. No reference cycle survives an IRP finishing.
- Opening a device whose manager is gone yields a file with no IRP; I/O on it fails `STATUS_FILE_DELETED`.

## 3 Server requests

Request numbers are the shipped runtime's protocol slots. Offsets are bytes into the request/reply record (`31d`). `ptr` = 64-bit client pointer, `h` = 32-bit handle.

| # | Request | Request fields | Reply fields | Errors (in check order) |
|---|---|---|---|---|
| 251 | `create_device_manager` | access@12, attributes@16 | handle@8 | — |
| 252 | `create_device` | rootdir h@12, user_ptr@16, manager h@24, name (UTF-16 data) | — | manager: `INVALID_HANDLE`/`OBJECT_TYPE_MISMATCH`; rootdir; relative name without root `OBJECT_PATH_SYNTAX_BAD`; name exists `OBJECT_NAME_COLLISION`; parent missing `OBJECT_PATH_NOT_FOUND`; pointer already mapped `NO_MEMORY` (device not created) |
| 253 | `delete_device` | manager h@12, device ptr@16 | — | manager; ptr unmapped or not a device `INVALID_HANDLE`; already deleted → success |
| 254 | `get_next_device_request` | manager h@12, prev h@16, status@20, user_ptr@24, pending@32, iosb_status@36, result@40, data | params[32]@8, next h@40, client_tid@44, client_thread ptr@48, in_size@56, data | manager; next input larger than reply space `BUFFER_OVERFLOW` (in_size set, IRP stays queued); empty queue `PENDING` |
| 139 | `set_irp_result` | handle h@12, status@16, size@20, data | — | `INVALID_HANDLE`/`OBJECT_TYPE_MISMATCH`; the handle is closed |
| 255 | `get_kernel_object_ptr` | manager h@12, handle h@16 | user_ptr@8 (0 = unmapped) | manager; handle |
| 256 | `set_kernel_object_ptr` | manager h@12, handle h@16, user_ptr@24 | — | manager; handle; unsupported type or pointer already mapped `INVALID_HANDLE` |
| 257 | `grab_kernel_object` | manager h@12, user_ptr@16 | — | manager; unmapped or already owned `INVALID_HANDLE` |
| 258 | `release_kernel_object` | manager h@12, user_ptr@16 | — | manager; unmapped or not owned `INVALID_HANDLE` |
| 259 | `get_kernel_object_handle` | manager h@12, user_ptr@16, access@24 | handle@8 | manager; unmapped `INVALID_HANDLE` |

- Handle `0xffffffff` / `0xfffffffe` name the calling process / thread in every handle field.
- `params` layout per call type (`type`@0): CREATE access@4 sharing@8 options@12 device ptr@16 file h@24; CLOSE/FLUSH file ptr@8; READ key@4 out_size@8 file ptr@16 pos@24; WRITE key@4 file ptr@8 pos@16; IOCTL code@4 out_size@8 file ptr@16; VOLUME info_class@4 out_size@8 file ptr@16; FREE obj ptr@8; CANCEL irp ptr@8. Types: NONE 0 … CANCEL 9 in that order.

## 4 Request pump

`get_next_device_request` first answers the IRP the host holds (if any), then hands out the next:

1. Answer: the IRP records `user_ptr`. An I/O IRP (READ/WRITE/FLUSH/IOCTL/VOLUME) records `pending` and becomes *answered*; `prev ≠ 0` finishes it with `iosb_status`, `result` and the data (truncated to the caller's output size). A canceled answered IRP queues CANCEL now that its pointer is known. Any other IRP is retired. The `prev` handle and a CREATE's file handle are closed here, only when an IRP was current.
2. Next: the head IRP's requester (`client_thread` = its mapped pointer in this manager, `client_tid`); an IRP with a file gets an IRP handle (`next`) in the host; CREATE gets a host handle to the new device file (closed when the host answers); CLOSE/READ/… carry the file's mapped pointer; the IRP's input moves to the reply. The sync object resets when the queue empties.

## 5 Caller side

| Service on a device file | IRP | Input | Output |
|---|---|---|---|
| `NtCreateFile`/`NtOpenFile` of a driver device | CREATE (access, sharing, options) | — | — |
| last handle close | CLOSE | — | — |
| `NtReadFile` | READ (pos = offset or 0) | — | data → buffer |
| `NtWriteFile` | WRITE (pos) | buffer | — |
| `NtFlushBuffersFile` | FLUSH | — | — |
| `NtDeviceIoControlFile`, `NtFsControlFile` | IOCTL (code) | input; for non-buffered methods followed by the output buffer's contents | data → output buffer |
| `NtQueryVolumeInformationFile` | VOLUME (class) | — | data → information buffer |
| `NtCancelIoFile(Ex)` | marks matching IRPs canceled; CANCEL queued once the host knows the IRP | — | — |

- CREATE and CLOSE are queued, not awaited: the open succeeds and returns before the driver sees IRP_MJ_CREATE. A driver host opening its own device from its dispatch thread would otherwise wait on itself. The driver's create status therefore never reaches the opener (KI-1435).
- A refused submit (device deleted) returns its status with no IOSB, event or APC report.
- Synchronous handle (`FILE_SYNCHRONOUS_IO_*`): the caller waits until the IRP finishes, then reports through `nt_io_report`. An interrupted wait cancels the IRP and reports `STATUS_CANCELLED`.
- Overlapped handle: the caller waits until the host answers. Pending → returns `STATUS_PENDING`; the finish later reports IOSB, then APC or completion port, then event (`31fy` order). Finished before the answer → reports and returns the final status. Exactly one report per IRP.
- Cancel returns immediately; completion arrives through the driver's own finish (normally `STATUS_CANCELLED`).

## 6 Kernel-object map

Per manager: client pointer ↔ object. Mappable: event, file, device, device file (by object identity); thread (by task), process (by thread group) — so every handle to one thread maps to one pointer. A map entry holds a weak target; `grab` makes it own a reference, `release` drops it. `get` returns the newest pointer for an object in that manager.

- Death: a mapped identity carries a death notice armed at mapping. Its final release (any context, any caller lock) only schedules a static process-context work item; the worker unmaps each manager's dead unowned entries, queues one FREE per pointer and sets that manager's sync, so an idle host wakes. FREE precedes any reuse of the pointer because the entry is removed only when FREE is queued.

## 7 Mount point manager owner

`\Device\MountPointManager` and `\??\MountPointManager` are the kernel's (`nt_mount_mgr`), published at namespace seed. The shipped `mountmgr.sys` is registered as boot-start service `MountMgr`; when a driver host loads it, its device create collides (`OBJECT_NAME_COLLISION`) and the driver fails to start. One owner, never two. Windows-correct registration of a kernel-provided boot driver — the service control manager reporting it running from the kernel's `\Driver\MountMgr` object instead of starting a host copy — is KI-1436.

## 8 Server scope (KI-1427)

One machine object namespace; machine services (service control manager, driver hosts) run as SYSTEM and persist across account sessions. Per-account setup (HKCU defaults, `Volatile Environment`, profile) binds to the logon session (`\Sessions\<n>\BaseNamedObjects`, token session id), not to the machine boot event. No per-account object servers. No server-generation shutdown: driver hosts and the devices they publish live until machine shutdown (`31fl§6`). Revision of `31ab§3` follows under KI-1427.

## 9 Tests

- manager sync tracks queue emptiness; FIFO hand-out; CREATE carries a host file handle and the device pointer; CLOSE/READ/… carry the file pointer.
- answer before finish: overlapped waiter sees pending; finish with data truncated to the output size; exactly one completion.
- `prev` finishes immediately and is closed only while an IRP is current; non-I/O IRPs retire on answer; `set_irp_result` finishes and is idempotent.
- input larger than reply space overflows without dequeuing.
- cancel before dispatch queues CANCEL after the answer; cancel after the answer queues it at once; cancel scope matching.
- delete device: name unlinked, pending IRPs fail `FILE_DELETED`, later submits refused; idempotent.
- manager destroy fails every unfinished IRP and drops owned references.
- map: set/get/grab/release error ladder, duplicate pointer, newest-pointer lookup, FREE queued for a dead unowned target and never for an owned one; a mapped object or thread's final release arms the reclaim, which wakes an idle host.
- an ending thread cancels its driver IRPs; a port-only IRP survives it.
- name rules: collision with an existing object (the kernel mount manager), missing parent.
