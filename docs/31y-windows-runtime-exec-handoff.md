# Windows runtime-owned PE execution handoff

Status: FROZEN  
Frozen: 2026-12-01

The NT runtime supplies the kernel with a root PE image plus an optional
explicit, copied module catalog. The tagged `ExecuteWithCatalog` service is
the handoff used by a Linux-personality Wine launcher; it is not part of the
Linux `execve` ABI.

The kernel validates and copies every user buffer, rejects duplicate or
malformed PE modules through the shared catalog, and commits the image using
the existing transactional PE loader. A successful commit switches the task
to the NT personality. A failed request leaves the caller's Linux image and
personality unchanged.

The native NT loader decides the Windows DLL search order and probes the mounted
VFS. The kernel never searches Linux ELF library directories or uses Unix `.so`
files as an alternate NT DLL source. The runtime can seed `kernel32`, `user32`,
`advapi32`, and other Wine-derived PE modules for the same canonical catalog.

The launcher reports the handoff as a phase/operation/outcome record. A host
without the tagged NT selector reports `handoff/execute_with_catalog/unavailable`
with the selector and `ENOSYS`; a nonzero NTSTATUS is `rejected`; only zero
NTSTATUS is `committed`. Preflight success never implies execution.

## 1

Unix module search order. The handoff carries no Unix library bytes; it
records where a builtin module's Unix library is resolved on demand.

| Field | Contract |
|---|---|
| `unixlib_dirs` / `unixlib_dirs_len` | NUL-separated absolute directories; first = runtime Unix module directory, rest = `DT_NEEDED` search order; `len = 0` records none |
| bounds | ≤64 directories, ≤32 KiB encoded, each path ≤4096 bytes; malformed list → `STATUS_INVALID_PARAMETER`, Linux image unchanged |
| lifetime | per process, replaced by each committed handoff, inherited by NT children created with `NtCreateUserProcess` |

Load-time resolution (both Unix-library query routes, one kernel owner):

| Step | Rule |
|---|---|
| object name | base name, ASCII only, lower-cased, last extension replaced by `.so` (appended when none) |
| library | `<module dir>/<object>` only; library directories are not searched for it |
| `DT_NEEDED` / interpreter | name containing `/` is a path; otherwise first readable `<dir>/<name>` in recorded order |
| read | lookup from the caller's root, read access, executable-mapping mount; bytes read once are the bytes admitted and mapped |
| missing library or dependency | whole load aborts with nothing mapped; query returns `STATUS_DLL_NOT_FOUND` |

ELF admission (type, closure ordering, cycles, interpreter rules) is unchanged
and stays in the loader.
