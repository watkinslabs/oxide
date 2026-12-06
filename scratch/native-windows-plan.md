# Native Windows plan

Status: ACTIVE 2026-12-05. Owner: Chris Watkins. Chart: https://claude.ai/artifact/EQpaNjxjxxGwtvFG22mKws

## 1 Goal

A real 64-bit Windows game is playable in an oxide VM on the desktop, running natively on oxide's own NT kernel with no Steam.

Done means, on current main with 4 vCPUs and Venus on the host GPU:
- vkQuake and a 64-bit Direct3D 11 game (rendered by DXVK) each launch from the GNOME app grid.
- Both render in their window, take keyboard, mouse and gamepad input, and play audible sound.
- vkd3d-proton runs a 64-bit Direct3D 12 test program.

## 2 Identity (decided)

| Rule | Meaning |
|---|---|
| Dual ABI | The kernel natively runs ELF and PE. It natively serves Linux and NT syscalls and objects. |
| .exe is native | The kernel recognises PE as a built-in format beside ELF. It is never a binfmt_misc rule, helper or interpreter. |
| One door | App-grid launch, `execve("x.exe")` and NtCreateUserProcess all build the process through one kernel path. |
| ntdll mapped by the kernel | The kernel maps the .exe and Wine's ntdll from one fixed system folder (the System32 equivalent). The first thread starts in ntdll's startup routine. ntdll loads other DLLs itself. |
| Ring-0 drivers | `.sys` PE drivers load into kernel mode, as Windows does. This replaces the user-mode driver host. |
| One device, one driver | A device is owned by either its Linux driver or its native Windows driver, never both. **The GPU is owned by Linux** (virtio-gpu/Venus); Windows reaches it through winevulkan, DXVK and vkd3d. |
| Wine is absorbed | Wine's pieces become oxide over time (Rust). Wine changes go under `tools/wine-patches/` until then. |
| binfmt_misc | Stays, Linux-shaped, for non-Windows formats only. |

## 3 Standing rules

- Any change to core kernel design needs the owner's explicit OK first. That covers exec, VFS, scheduler, locking, mm and drivers, and anything else that changes what the OS natively is.
- Memory-management changes need explicit approval, per change.
- No hacks, shims, fallbacks or second owners. Foundation first, every caller migrated, old owner deleted in the same lane.
- One lane at a time. Every change merges to main with hosted tests and a positive control.
- Boots reuse the built image. At most 2 boots per lane, then build a harness.
- No 32-bit or WoW64 work. No Windows NT on ARM, but the aarch64 build stays green.

## 4 Work

| Status | Branch | Item |
|---|---|---|
| DONE | F1680-native-pe-exec | Native PE start: kernel PE format, kernel-mapped ntdll, one door for every start. Retire the Linux helper launcher and the `.exe` binfmt rule. Closes KI-1653. |
| DESIGN | — | Ring-0 driver support: `.sys` loader, ntoskrnl/HAL export surface, IRQL, per-device ownership policy (GPU decided: Linux). Designed with the owner before any lane. |
| IN PROGRESS | sound done (#8075-#8080); D3D11 game renders (#8087, DOOM Retro); B3957 (#8089) keys+pad; B3958-nt-shot-freeze-mouse-queue (shot freeze, mouse) | Game goal on the native door: DXVK D3D11 game from the app grid (chosen: DOOM Retro 6.3, GPL-3.0, with Freedoom 0.13.0 IWADs, BSD-3-Clause; a real game whose x64 build renders through SDL's Direct3D 11 renderer by default, `vid_scaleapi "direct3d"`, so no setting is forced; SDL2 pad and SDL_mixer sound like vkQuake; RetroArch needs a core plus content and an SDL2 game with only a hint-selected renderer is weaker), sound (KI-1532, KI-1533), pad, keyboard and mouse. vkd3d-proton D3D12 test: F1684 stages vkd3d-proton 3.0.1 and the in-tree d3d12clear test on the app grid; renders on Venus, PASS line still to observe (KI-1756); KI-1479 not needed for D3D12. Final visible check on the desktop, with warning first. |
| TODO | — | Second wineserver audit pass: window, queue, hook, clipboard, class, winstation, input. Then fix lanes for it. |
| DONE | F1681-shared-image-pages | KI-1640 image map address and mapping info: per-image address from the image ranges on the image's mapping record, held by sections and views (vm_file), released with the last; pe_image_info, version, name, export name. Placement at the map address not adopted (KI-1677). |
| DONE | B3936-nt-unify-loader-remnants (#8073) | KI-1647 (unreachable library routines and kernel LdrLoadDll), KI-1648..1651 (exec details, debugger probe). |
| TODO (Linux) | — | KI-1652 autofs automount on mount roots: Linux VFS defect (core change approved 2026-12-05). |
| TODO | — | Absorb Wine into oxide (Rust), piece by piece. |
| DONE | F1681-shared-image-pages | KI-1668 shared image pages: views map the image file's pages privately (CoW), private pages only where the file page is not the view page (fixups, boundaries, misaligned spans); private read fault maps the resident cache page (KI-1675). |
| TODO (last) | — | Benchmark against Linux + Proton: same VM size, same Venus GPU, same game and benchmark, once on stock Fedora with Proton and once on oxide. Measure FPS, frame-time spikes, load time, input latency and memory. Decides where the Rust rewrite goes: core (ntdll, win32u unix half, input/drivers) in Rust, upstream Wine for the long tail. |

## 5 Done so far

| PR | What |
|---|---|
| #8041–#8051 | First wineserver audit pass: 218 of 226 divergences fixed in the kernel NT layer. |
| #8052 | binfmt_misc (Linux-shaped) and the fake in-kernel ntdll deleted. Its `.exe` routing through binfmt_misc is replaced by F1680. |
| #8039 | Gamepad reaches vkQuake. |

## 6 Open decisions

- Decided: the GPU is owned by Linux (virtio-gpu/Venus).
- Decided: system folder `/windows/c/windows/system32` (`C:\windows\system32`), defined once in `winlayout`.
