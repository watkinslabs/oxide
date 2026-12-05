# Windows PE execution commit

FROZEN 2026-12-05. Dep:`01`,`02`,`11`,`13`,`14`,`31`,`31a`,`31b`,`31c`,`31d`,`31y`,`52`,`53`. Provides: x86-64 PE process commit for the runtime launcher's handoff.

## 1 Contract

- `execve(2)` never commits a PE image. A PE reaches its interpreter through the binfmt_misc handler the image registers (`31§13`); with none registered the exec is `ENOEXEC`.
- The launcher's catalog handoff (`31y`) is the only PE commit. The catalog must carry the runtime module; the kernel maps the image and that module and enters the module's initialization, which loads everything else. The kernel publishes no export page and binds no import.
- PE commit maps image, stack, PEB/TEB, and process parameters into a private address space.
- PE commit publishes NT task state only after image and environment construction succeeds.
- Failed PE construction leaves the caller's Linux image and task personality unchanged.
- NT processes use canonical OS Tasks, ThreadGroups, PID namespaces, procfs and resource accounting; NT process handles reference those owners, never a parallel process registry.
- Initial PE commit and native child-image creation publish executable basename through the canonical exec comm setter. A child receives its image name before task publication; the constructor's diagnostic name must not remain its process name. Existing comm byte truncation and exec notifications apply unchanged.
- aarch64 rejects Windows PE execution because the supported Windows target is x86-64.

## 2 Entry state

| Field | Source |
|---|---|
| `RIP` | PE optional-header entry RVA plus mapped image base |
| `RSP` | 16-byte aligned stack top below x64 shadow space |
| `GS_BASE` | first-thread TEB |
| task personality | NT marker, separate from Linux `personality(2)` |

## 3 Tests

- a raw PE `execve(2)` with no handler registered is refused by the native loader, and with one registered runs its interpreter (`binprm::tests`);
- a catalog without the runtime module cannot hand over;
- PEB image base and size match the mapped image, not caller metadata;
- malformed PE/environment input rolls back all mappings;
- native child identity tests use real Task comm storage and exec notification hooks, check executable basename/truncation, and reject removal of the production identity publication hook;
- Linux kernel target builds remain unchanged;
- x86-64 and aarch64 kernel target checks pass.
