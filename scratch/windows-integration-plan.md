# Windows integration plan (2026-12-01)

Goal: Windows apps run natively on oxide (kernel = NT/win32k owner, Wine PE DLLs user mode). Each stage leaves exactly one owner per invariant: no shim, fallback, cache or second source of truth survives a merge. One acceptance boot per stage (`tools/windows-notepad-acceptance.py`, detached).

| Status | Stage | Branch | Owner after stage | Rows |
|---|---|---|---|---|
| MERGED #7791 | S1 child hide/move/destroy exposes parent area | B3711 | `win32_window/expose.rs` | KI-1131 |
| MERGED #7792 | S2 initial process environment: host → dynamic → registry layers; registry first-run state carries wine.inf env values; launcher defaults/allowlist deleted | B3712 | launcher `windows-runtime/src/environment.rs`; registry `new_with_startup_state` | KI-1138 |
| OPEN | S3 NtQuerySystemInformation full class surface (CPU, processor, performance, time-of-day, ...) | | `syscalls` system-info work fn | |
| OPEN | S4 `\??\unix` NT namespace + WINEDATADIR/WINEHOMEDIR/WINECONFIGDIR/WINEDLLDIRn dynamic vars | | nt_path | |
| OPEN | S5 prefix bootstrap by Wine's own wineboot (wine.inf via setupapi, volatile env, PROCESSOR_*, ComputerName); delete hand-written registry startup subset | | wineboot.exe | |
| OPEN | S6 dialog surface: Open/Save, Print/PageSetup, Font, Find/Replace, GoTo, About, MessageBox — fix each failure | | | KI-1137 |
| MERGED #7793 | S7 window surface extent owned by its rectangle; stale frames clipped | B3713 GDI window surface | KI-1132 |
| OPEN | S8 cursor trails, frameless message box | | | KI-1136 |
| OPEN | S9 SetErrorMode / ProcessDefaultHardErrorMode | | | KI-1139 |
| OPEN | S10 winsxs manifests / comctl32 v6 activation | | | KI-1140 |
| OPEN | S11 desktop decoration: mutter-x11-frames absent at failure point; dialog management decided once (KI-0689) | B3714 | | KI-1133, KI-1134 |
| OPEN | S2b TEB/PEB layout vs PE runtime + WINEDEBUG channel table (Wine diagnostics) | | exec process_env | KI-1146, KI-1147 |

## Restructure: one owner per win32k/NT responsibility (2026-12-01)

Each stage makes one owner for a responsibility, implements that owner's whole reference surface (not single entries), deletes every other decision point, and adds a coverage test that fails when an entry of the reference switch or class table is unhandled. Order by blast radius.

| Status | Stage | Owner after stage | Replaces | Coverage gate |
|---|---|---|---|---|
| MERGED #7797 | R1 default window procedure | ipc `win32_window/def_proc.rs` decision + syscalls `nt_window/def_window_proc.rs` executor | raw_callback DefWindowProc special cases, dispatch DefaultProc preamble + lock arm, rect_query `default_proc_state`, ipc `default_window_proc`/`_for_rect`, menu bar default entry | every message of the reference default procedure decided explicitly |
| IN-PROGRESS | R0 synchronous user-mode callbacks (NT `KeUserModeCallback` / `NtCallbackReturn`, both arches); every kernel→user callback enters `ntdll!KiUserCallbackDispatcher` → `PEB->KernelCallbackTable[id]` | `sched::nt_callback` nested kernel frame + one `user_mode_callback(id,args)` | 15 completion kinds, send/position/create/redraw/paint/hook continuations, `wndproc_continuation` support trampoline, direct-to-wndproc frames in `nt_rtl.rs` | every callback id the kernel issues is a reference user32 callback id; zero `STATUS_PENDING` control flow in nt_window |
| OPEN | R2 message layer (send/post/dispatch/retrieval, hooks); size/move/show sent through the position transaction (straight-line after R0) | per ownership map | trap vs raw duplicate paths; 4 WM_SIZE/WM_MOVE post sites; in-lock ShowWindow + posted WM_SHOWWINDOW; `show_order` publisher; placement min/max refusal | | per ownership map | trap vs raw duplicate paths | |
| OPEN | R3 painting / update regions / RedrawWindow | | | |
| OPEN | R4 NT information services (process, thread, system query/set) | one class table per service | partial per-class arms in nt_process_handles, nt_process_info_policy, nt_dispatch, nt_priority, nt_system_info | every reference class decided (implemented, or the reference's own NOT_IMPLEMENTED/INVALID_INFO_CLASS) |
| OPEN | R5 DC / visible region / window surface | | | |
| OPEN | R6 window positioning, lifecycle, focus/activation, menus, classes | per ownership map | | |

Measured inputs: default procedure answers ~7 of the reference's ~60 messages (rest return 0); NtQueryInformationProcess handles 13 of ~45 classes (handle count at the wrong class number 51 instead of 20), NtSetInformationProcess 3 (ProcessDefaultHardErrorMode missing breaks SetErrorMode), NtQuerySystemInformation 2 of ~40 (SystemCpuInformation missing breaks GetSystemInfo).

R0 evidence (2026-12-01): ShowWindow, min/max, WM_SIZE/MOVE are missing or posted because each nested callback needs a hand-written state machine: 15 completion kinds, 21 files with continuations, ~1,600 lines in send/position/create/paint/redraw callback modules, 90 `STATUS_PENDING` sites. Reference (NT and the shipped runtime): kernel frame waits on its own stack; user frame `{shadow[4],args,len,id,machine_frame}` 0x58 (x86-64) / `{args,len,id,unknown,lr,sp,pc}` 0x30 (arm64) + copied args; entry `KiUserCallbackDispatcher`; ≥0x2000 kernel stack left else `STATUS_STACK_OVERFLOW`; `NtCallbackReturn(ret_ptr,ret_len,status)`; no active frame → `STATUS_NO_CALLBACK_ACTIVE`. Spec: revise `31fd`.

R0 progress on F1654 (2026-12-01):

| Status | Item | Notes |
|---|---|---|
| DONE | primitive: chain + entry_top + arch enter/resume (x86, arm) + call/call_with/NtCallbackReturn + layout tests | sync.rs, sync_layout.rs, hal nt_callback.rs |
| DONE | Routine producers: delay-load hook, native thread factory, native GDI (text/measure/query/nonclient/menu cells); private COMPLETE/COPY ops deleted; nt_text_order deleted | helper return legs → NtCallbackReturn |
| DONE | Dispatcher producers: InitBuiltinClasses, WinEvent chain, DrawScrollBar paint/refresh | hook_chain fixture rewritten (9 cases, positive control) |
| IN-PROGRESS (lane W) | call_window_proc via NtUserCallWinProc + message packing + WH_CALLWNDPROC(RET) | worktree kernel-F1654w |
| OPEN | send pump + send_for_current/send_resumable + Continuation type → straight-line on call_window_proc | send/live.rs, send/work.rs, reply.rs |
| OPEN | create (NCCREATE/NCCALCSIZE/CREATE/REJECT) and destroy (DESTROY/NCDESTROY) straight-line | create.rs, dispatch.rs, nt_window.rs |
| OPEN | position (CHANGING/NCCALC/CHANGED) straight-line; remote/compositor queues | position/live.rs, work.rs, remote.rs |
| OPEN | paint_prepare / redraw / paint_callbacks continuations; mouse_activate / set_cursor continuations; window hooks (hook_callback.rs) | |
| OPEN | delete: nt_callback::Stack/Frame/Completion/Preserved, nt_callback_frame capture/restore, callbacks.rs, wndproc_payload, kernel_callback::begin, begin_wndproc_*; grep gate (no STATUS_PENDING control flow) | |
| OPEN | fixtures: scroll/redraw joined_hosted, output_dispatch, paint_prepare, position tests | |
| OPEN | spec 31fd§3: level carries the full callee-saved FP set (not only control words) | revise branch |
