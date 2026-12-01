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
