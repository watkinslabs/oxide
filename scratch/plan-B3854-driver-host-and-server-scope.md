# B3854 plan: driver host (KI-1428/KI-1429), server scope (KI-1427)

DRAFT 2026-12-03. Measured input: gen-b3852b `/home/nd/oxide/lane-scratch/B3852/acc/uart.log`.

## 1 KI-1428 mechanism (measured)

| step | evidence |
|---|---|
| services.exe starts each kernel-driver service group in `winedevice.exe` (pid 292: MountMgr/NDIS/nsiproxy group; pid 346: winebth/winebus from PnP install) | uart 2840-2860; SetupDiInstallDevice error 31 for winebth/winebus |
| ntoskrnl asks the object server for a device manager; `server_call` maps no device request -> `STATUS_NOT_IMPLEMENTED` | `nt_wine_unix/server.rs` `server_request_kind` |
| `KeGetCurrentThread` maps the thread handle through `get_kernel_object_ptr` (also unmapped) -> NULL | two `get_device_manager failed` lines per host |
| `IoGetCurrentProcess` reads `+0x18` of NULL in `wine_ntoskrnl_main_loop` | fault offset 0x13b27 of shipped ntoskrnl.exe (addr2line) |
| crash -> AeDebug `winedbg --auto` + conhost, never exit; non-system processes keep the root generation alive (`31fl§6`) | AFTER-SHUTDOWN process list |

No short fix exists that is not a workaround: the reference object server always serves these requests. Disabling the driver services or tolerating NULL in the driver host would hide KI-1429.

## 2 KI-1429 driver host (kernel object server owns it)

| Status | Branch | Item |
|---|---|---|
| OPEN | - | Spec (new `31` child, DRAFT->FROZEN): device manager object (waitable, signalled while IRPs queued); per-manager handle<->driver-pointer map with grab/release refs; driver-created devices published in the object namespace, owned by their manager; IRP kinds create/close/read/write/flush/ioctl/volume/free/cancel; caller blocks (or pends async with IOSB/event/APC) until `set_irp_result`; manager close fails queued IRPs and deletes its devices. Pin errno/ordering by hosted tests. |
| OPEN | - | One-owner decision for `\Device\MountPointManager`: kernel-native `nt_mount_mgr` vs shipped `mountmgr.sys` (+`mountmgr.so`). Windows: driver in kernel; reference: driver in host. Exactly one survives; the other's callers migrate in the same stage. |
| OPEN | - | Implementation: `sched::nt_object` device-manager type + IRP queue (ungated, hosted-tested); `nt_wine_unix/server.rs` request shims; `nt_file`/`nt_device_io`/read/write/flush/volume/close route a manager-owned device to the queue. |
| OPEN | - | Verification: boot shows winedevice hosts running as system processes (marked by the service dispatcher), no winedbg after setup. |

## 3 KI-1427 server scope: decision needed (spec revision `31ab§3`, `31fl§6`)

Oxide is one machine with many accounts: drives (`/windows/<x>`, `nt_dos_drive`) and the registry service are machine-wide, HKCU per account. The reference instead runs one server per (uid, prefix), each with its own C:, HKLM and service manager.

| option | shape | consequence |
|---|---|---|
| A reference | one object server (namespace root, shutdown generation, desktops) per (uid, machine config); process binds at parentless NT exec, children inherit | two service managers and two `wineboot --init` runs over one machine HKLM, service database and `C:\windows`: competing owners of machine state. Rejected unless drives/HKLM also become per account. |
| B Windows (recommended) | one machine namespace; machine services run as SYSTEM and persist; per-account setup (HKCU defaults, `Volatile Environment`, profile) keyed to the logon session (`\Sessions\<n>\BaseNamedObjects`, token session id) instead of the machine boot event | a second account gets its own session setup; its `StartServiceW(RpcSs)` reaching the machine service manager is correct. Remaining defect: machine services.exe fails to start rpcss (`NtCreateUserProcess c0000022`, `NtQueryValueKey/NtSetValueKey c0000001`) - measure under KI-1427. The 3000 ms generation shutdown (`31fl§6`) no longer ends machine services. |

Order: KI-1429 spec -> KI-1429 code (closes KI-1428) -> KI-1427 spec revision per chosen option -> code. KI-1427 code must not start before the option is chosen (no dual owner of session setup).
