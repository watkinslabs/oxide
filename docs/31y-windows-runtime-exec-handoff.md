# Windows Unix library search and loader helper

FROZEN 2026-12-05. Dep:`01`,`02`,`31a`,`31e`,`31fd`,`31ge`,`31h`,`31n`,`31p`,`52`,`53`.

The process's Unix half (`31e§6`) loads Wine's Unix-side libraries on
demand; the kernel records where they are found and the table each publishes.
The kernel never searches Linux ELF library directories for an NT DLL and
never uses a Unix `.so` as an NT DLL source.

## 1

Unix module search order: where a builtin module's Unix library is resolved
on demand. No Unix library bytes are staged.

| Field | Contract |
|---|---|
| `unixlib_dirs` / `unixlib_dirs_len` | NUL-separated absolute directories; first = runtime Unix module directory, rest = `DT_NEEDED` search order; `len = 0` records none |
| bounds | ≤64 directories, ≤32 KiB encoded, each path ≤4096 bytes |
| lifetime | per process: set by a parentless start from the system layout (`31e§5`), inherited by NT children created with `NtCreateUserProcess` |

Load-time resolution (both Unix-library query classes, one resolver):

| Step | Rule |
|---|---|
| object name | base name, ASCII only, lower-cased, last extension replaced by `.so` (appended when none) |
| library | `<module dir>/<object>` only; library directories are not searched for it |
| `DT_NEEDED` / interpreter | resolved by the process dynamic loader (`§2`); the kernel maps no ELF object |
| no recorded order, no module dir entry | query returns `STATUS_DLL_NOT_FOUND`; no helper entered |

## 2

Process-loader helper. The process's own dynamic loader is the one owner of
Unix library mapping, relocation, TLS, IFUNC and constructors; the kernel
records only the table it publishes.

| Field | Contract |
|---|---|
| Selector | `NtQueryVirtualMemory`, information class 1008 |
| REGISTER | a0=0, a1=entry, a3=return leg, a4=version 1; once per process, after native factory registration (`31n`), before the first PE instruction; both addresses executable; NTSTATUS |
| Entry | `31fd` `Routine` on the querying Task; requires Running native attachment or the initial Task (`31ge§1` rule); none → `STATUS_DLL_NOT_FOUND` |
| Request | repr(C), 64 bytes: version/op/flags/path_len u32, path u64, name_len/reserved u32, name u64, module/funcs/wow64_funcs u64; path (absolute, ≤4096) and name (≤255) copied NUL-terminated after the header |
| op 1 LOAD | `dlopen(path, RTLD_NOW)`; flags bit0 selects `__wine_unix_call_wow64_funcs` else `__wine_unix_call_funcs`; table published through class 1005 under `name`; no table → `__wine_unix_lib_init` run, handle 0; reply module = loader handle, funcs = table |
| op 2 UNLOAD | `dlclose(module)`; failure → `STATUS_INVALID_HANDLE`; reply funcs/wow64_funcs = each table retired once the object left the process (0 while loaded); kernel unregisters them |
| Return leg | `NtCallbackReturn(&status, 8, 0)`; reply read from the request record before return to user mode |

| Query | Answer |
|---|---|
| 1000/1001 builtin | length ≠ 8 → `STATUS_INFO_LENGTH_MISMATCH`; foreign process → `STATUS_INVALID_HANDLE`; success writes the table handle |
| 1002/1003 by name | foreign process → `STATUS_INVALID_HANDLE`; success writes `{module, table}` truncated to the buffer length; a failed load releases its handle |
| 1004 unload | reads the module handle at the address; foreign process or unknown handle → `STATUS_INVALID_HANDLE` |
| no object | `STATUS_DLL_NOT_FOUND` |
| neither export | `STATUS_ENTRYPOINT_NOT_FOUND` |
| init entry failure | its NTSTATUS |
| table named but not published | `STATUS_ENTRYPOINT_NOT_FOUND` |

Tests: `windows-runtime` (`nt-host`) `native_loader::tests` open the built Wine Unix
modules through the process loader (table bounds, WoW64 selection, missing
object, missing entry, registration refusal, unload retirement); `syscall`
`nt_native_loader` pins the request layout.
