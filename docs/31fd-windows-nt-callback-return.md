# Windows NT user-mode callbacks

FROZEN 2026-12-01. Dep: 01,02,06,14,20,21,31b,31d,52,53,54. Synchronous kernel→user callbacks (`KeUserModeCallback`) and `NtCallbackReturn`, both arches.

## 1 Model

| Property | Contract |
|---|---|
| Caller | Kernel work fn on an NT-personality thread, inside a syscall, no spinlock or GUI lock held, IRQs on |
| Call | `user_mode_callback(id: u32, args: &[u8]) -> Result<Reply, Status>`; returns when user code calls `NtCallbackReturn` |
| `Reply` | `{ status: u32, ret_ptr: u64, ret_len: u32 }` exactly as user code passed them; `ret_ptr` names user memory of the calling thread |
| Waiting frame | Stays on its kernel stack, untouched, until the matching return; resumes as an ordinary function return |
| Nesting | User code in a callback may make any syscall, including one that issues a further callback; returns pop strictly LIFO |
| Ownership | One per-task callback chain in `sched::nt_callback`; no other module saves, rewrites or restores a user frame to run user code |
| Entry kinds | `Dispatcher { id }`: window-manager callbacks, `id` in the runtime's user32 `KernelCallbackTable` index space (`PEB+0x58` on 64-bit), that table's argument layout; `Routine { entry, args[4], return_leg }`: one user function called with the platform C ABI, for work the reference runs in user mode inside the same process (delay-load failure hooks, the native GDI and thread helpers) |
| Return path | Every entry kind ends in `NtCallbackReturn`; no other completion syscall, op or class exists |

## 2 Kernel stacks

| Item | Contract |
|---|---|
| Per level | Each active callback owns one guarded kernel stack from the task-stack allocator, of the size of the entry stack it is called from (§8), tagged with the owning tid |
| Entry top | Per-task `entry_top`: the top of the newest stack in the chain (the base stack when the chain is empty). Every publication that today reads `task.kernel_stack` reads `entry_top`: x86 TSS RSP0 and the syscall-entry per-CPU slot; aarch64 EL0 entry SP and the EL1 bad-stack bound |
| Frame location | The user-register frame (`PtRegs` / `SvcFrame`) of the current entry is derived from `entry_top`; the waiting frame below an older top stays addressable through its chain entry |
| Depth | At most `NT_CALLBACK_DEPTH = 64` levels; a call past it, a failed stack allocation, or a call with under `CALLOUT_RESERVE` stack left (§8) returns `STATUS_STACK_OVERFLOW` without entering user mode |
| Release | A level's stack is freed after control is back on the older stack; a thread that exits with levels active frees every chain stack with the task, after it is off-CPU |

## 3 User entry (per arch)

User stack pointer `usp` is derived from the interrupted user frame's SP; layout is written by the kernel, then the thread enters user mode through the normal return-to-user path, exit-work loop included (`54§1`). `Dispatcher` entries use the layout below and enter `KiUserCallbackDispatcher` (ntdll export).

| Field | x86-64 offset | aarch64 offset |
|---|---|---|
| shadow space (zero) | 0x00, 32 B | — |
| `args` pointer (→ copied data) | 0x20 | 0x00 |
| `len` (u32) | 0x28 | 0x08 |
| `id` (u32) | 0x2c | 0x0c |
| reserved (zero) | — | 0x10 |
| machine frame: interrupted `rip`, `rsp` / `lr`, `sp`, `pc` | 0x30 rip, 0x48 rsp | 0x18 lr, 0x20 sp, 0x28 pc |
| copied argument data | 0x58 | 0x30 |
| `usp` | `(sp − (0x58 + len)) & !15` | `(sp − (0x30 + len) − 16) & !15` |

| Register on entry | x86-64 | aarch64 |
|---|---|---|
| PC | `KiUserCallbackDispatcher` | `KiUserCallbackDispatcher` |
| SP | `usp` | `usp` |
| Callee-saved GPRs | rbx, r12–r15 zero; rbp = interrupted rbp | x19–x28 zero; x29 = interrupted x29 |
| TEB register | gs base unchanged | x18 = TEB |

`Routine` entries: payload of `len` bytes copied to `p = (sp − 128 − len) & !15` (128 B below the interrupted SP is never written); x86-64 — `usp = p − 40`, `[usp]` = `return_leg`, `[usp+8, usp+40)` zero shadow space, `rcx, rdx, r8, r9` = `args`; aarch64 — `usp = p`, `x30` = `return_leg`, `x0..x3` = `args`, x18 as in the waiting frame. `return_leg` issues `NtCallbackReturn(&result, 8, 0)` with the routine's return value: the runtime's PE leg for PE routines, the helper's own leg for native helpers. Callee-saved GPRs are zero on entry, as for `Dispatcher`.

Kernel-side state carried by the level and restored on return: x86 MXCSR and x87 control word; aarch64 FPCR/FPSR; TEB `ExceptionList` (TEB+0). User registers of the waiting syscall are never copied: its frame is not reused.

## 4 NtCallbackReturn

| Input | Result |
|---|---|
| `(ret_ptr, ret_len, status)`, chain non-empty | Newest level popped; `entry_top` and its publications restored; waiting call returns `Ok(Reply)`; this syscall does not return to its caller |
| Chain empty | `STATUS_NO_CALLBACK_ACTIVE`, returns to caller |
| `ret_ptr`/`ret_len` | Not read by the return path; the waiting work fn copies what it needs and validates the length it expects |

## 5 Termination and signals

| Event during a callback | Contract |
|---|---|
| Thread or process exit | Runs on the newest stack; waiting levels never resume; no lock is held by them (§1 caller rule); stacks freed per §2 |
| Linux signal / APC delivery | Targets the current entry's frame (`entry_top`); waiting frames unaffected |
| Context switch | Saves/restores kernel SP as today; publishes `entry_top` of the incoming task |

## 6 Test contract

| Check | Oracle |
|---|---|
| Layout | Hosted test on the ungated layout fns: `Dispatcher` offsets/`usp` of §3 for len ∈ {0,1,8,0x58,4096} and `Routine` `usp`/return slot/shadow space, alignment per §3, args copied at the documented offset, both arches |
| Depth | Hosted: level 64 admitted, 65 → `STATUS_STACK_OVERFLOW`; allocation failure → `STATUS_STACK_OVERFLOW`, chain unchanged |
| Return | Hosted: empty chain → `STATUS_NO_CALLBACK_ACTIVE`; LIFO pop restores the previous `entry_top` |
| Entry top | Hosted: switch publication reads `entry_top`, not the base stack (positive control: base-stack read fails the test) |
| Guest | Notepad acceptance runs ≥3 nested callback levels (create → WM_NCCREATE → DefWindowProc → send) on x86-64; `make smoke` both arches |
| Coverage | Zero `STATUS_PENDING` continuation control flow and zero completion kinds remain in window/GDI/hook/thread/loader callback producers; no completion op other than `NtCallbackReturn` (grep gate) |

## 7 Unix-side callbacks

| Item | Contract |
|---|---|
| Entry | Unix library `KeUserModeCallback(id, args, len, &ret_ptr, &ret_len)`, the `ntdll.so` export (Oxide Wine patch); private `NtQueryVirtualMemory` class 1009 (`syscall::nt_native_callback`) |
| Run | One `Dispatcher { id }` level on the calling thread through the §1 owner; `args` copied as its payload |
| Answer | Callback's `NtCallbackReturn` status; its pointer/length written to `ret_ptr`/`ret_len` |
| Refusal | Thread not PE-entered or a system thread (`31n§2`) → `STATUS_INVALID_PARAMETER`; `len` > 1 MiB → `STATUS_STACK_OVERFLOW`; unreadable `args` or unwritable outputs → `STATUS_ACCESS_VIOLATION` |
| Test | Hosted admission test on the ungated decision (positive control: system thread admitted fails it) |

## 8 Window-system kernel stack

| Item | Contract |
|---|---|
| Sizes | One allocator, one slot shape (`sched::kstack`): `Thread` = 16 KiB (`THREAD_SIZE`), `Large` = 72 KiB; a slot is one guard page plus a `Large` stack, a stack maps the slot's top pages and every unmapped byte below it is guard |
| Conversion point | Syscall dispatch entry, before any service decode or entry work: a raw window-table ordinal (`0x1000 \| index`) from an NT task, claimed by the raw-ordinal origin check, entering on a `Thread`-size entry stack |
| Conversion | Allocate a `Large` stack, charge its growth to the task's kernel-stack memcg (base stack only), copy the entry's user frame to its top, install it where the old entry stack was (base stack, else the newest level's), publish it, restart the entry on it; the old stack is freed by the restarted entry |
| Failure | Stack or charge unavailable → the syscall returns `STATUS_NO_MEMORY` on the old stack, unconverted |
| Callback levels | A level's stack has the entry stack's size; a later window service converts a `Thread` level the same way |
| Callout reserve | `sync::call` admission: not NT → `STATUS_INVALID_PARAMETER`, then under `CALLOUT_RESERVE` (one page) left on the current stack → `STATUS_STACK_OVERFLOW` |
| Kernel window procedure | A kernel-run (internal-message) procedure with under one page left is not run; the send answers 0 |
| Arches | Conversion runs on x86-64, the only NT arch; aarch64 entry stacks stay `Thread` |
| Test | Hosted: conversion decision (window table only, NT only, `Thread` only, claim asked last); callout ordering and reserve; one-page procedure margin; slot geometry and size tag; level-stack swap. Stack-chain gate `nt-nested-send-16`: syscall entry + 16 nested internal-message turns fits `Large` less the procedure margin |
