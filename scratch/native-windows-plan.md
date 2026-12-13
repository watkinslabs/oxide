# Native Windows plan

Status: ACTIVE 2026-12-12. Owner: Chris Watkins. Chart: https://claude.ai/artifact/EQpaNjxjxxGwtvFG22mKws

## 1 Goal

A real 64-bit Windows game is playable in an oxide VM on the desktop, running natively on oxide's own NT kernel with no Steam.

Done means, on current main with 4 vCPUs and Venus on the host GPU:
- vkQuake and a 64-bit Direct3D 11 game (rendered by DXVK) each launch from the GNOME app grid.
- Both render in their window, take keyboard, mouse and gamepad input, and play audible sound.
- vkd3d-proton runs a 64-bit Direct3D 12 test program.

### Desktop acceptance run

Keep this path alongside the service inventory. Rerun it on the same kernel and
root image so changes to rendering, audio or input can be compared across apps.
Use four vCPUs, a Venus-capable host, GNOME and the release Windows runtime.
Record the main commit, runtime build ID, app launch path and guest logs. A
headless audio recording verifies output samples. Check speaker playback in
the visible desktop session after warning the operator.

| Program | Exercise | Evidence required |
|---|---|---|
| WordPad | Launch Oxide WordPad. Type, select, copy and paste. Open the file dialog and navigate to `Z:\`. | Legible toolbar icons, expected document text, populated root listing. Recheck KI-1816 and KI-1817. |
| Notepad | Launch Oxide Notepad and type. | Correct text and responsive window. |
| DOOM Retro 6.3 | Launch from the app grid with Freedoom 2, start a game, fire, move, turn and use the controller. | D3D11 through DXVK on Venus, changing game frames, responses attributable to each input and sound during gameplay. Check input latency separately under KI-1840. |
| vkQuake 1.37.0 | Launch from the grid with LibreQuake, enter a map and exercise the same controls. | Vulkan device, game frames, distinct keyboard, mouse and pad responses and sound. Check for a recurrence of KI-2308. |
| Oxide D3D12 Test | Run d3d12clear through vkd3d-proton and capture the final readback line. | KI-1756 requires `PASS frames=600 pixel=ff00ff00` and the Venus adapter identity. |

### B4137 baseline on bcdcd5c9a9

Release runtime `1dd4808d9f724073f72ac7f818905e6d60687b96454bd7183a343ffff3360959`.
Local captures are in `../lane-scratch/B4137/`. All games and editors
were launched from the grid. The D3D12 test used its desktop entry via
gtk-launch. The headless run used four vCPUs, 12 GiB and virtio-gpu Venus.

- **WordPad** displayed its toolbar, typed and selected text and listed
  directories at `Z:\`. First Ctrl+C / Ctrl+V failed in both editors.
  In Notepad the Edit menu worked and Wine traced CF_UNICODETEXT (format 13).
- **LibreQuake** entered a map, moved on W, turned with mouse and right
  stick, and fired on the trigger (25 to 24). Start and D-pad operated the
  menu. The game held renderD128. The captured audio peaked at 12885.
- **Freedoom 2** entered a map, turned with the mouse, fired on Ctrl (50
  to 49) and continued responding. Audio peaked at 7053. No pad response
  on two normal launches. A diagnostic launch with SDL_JOYSTICK_RAWINPUT=0
  accepted Start, A, right stick and trigger. The stock launcher still
  needs Raw Input HID enumeration, preparsed data and reports (KI-2372).
- **DXVK** loaded and created a D3D11 device at feature level 11_1
  (KI-1724). The earlier claim of D3D11 gameplay in #8087 is unverified.
  uart.log lines 1080–1097 show SetRotation failing before D3D9 swap
  chain resets. Verify the actual presenting API after KI-2371.
- **D3D12** passed. uart.log line 631 records
  `[D3D12CLEAR] PASS frames=600 pixel=ff00ff00 adapter="Virtio-GPU Venus (NVIDIA GeForce RTX 4090)"`
  through vkd3d-proton 3.0.1 (KI-1756).

### B4137 editor retest

The first shortcut used stale menu flags. Query the target again after
WM_INITMENUPOPUP returns so the application can enable Copy or Paste for
the current selection and clipboard contents. On the rebuilt kernel both
editors accepted the first Ctrl+A, Ctrl+C, Ctrl+End, Enter, Ctrl+V sequence.
WordPad text pasted into Notepad and the combined three lines pasted back
into WordPad. Local evidence in `../lane-scratch/B4137b/` includes
`nppaste.png`, `wppaste.png`, `wp-to-np.png` and `np-to-wp.png`.
This covers plain text. Delayed rendering and the broader clipboard suite
remain under KI-0522 and KI-2005. Retest MIDI music (KI-2374) separately
from sound effects.

### B4138 settings and saved games (KI-2373)

DOOM Retro stores its settings and new Freedoom 2 saves under the account's
`AppData/Local/doomretro`. Verify with a fresh account and repeat after login.
Machine setup replaces Default, so the profile service also copies missing
entries from a root-owned application template outside that tree.

1. Launch from the grid and set `vid_showfps off` in the console. Quit and
   relaunch. The counter stayed off and the template stayed on.
2. Save a map, fire once, quit and relaunch. F3 restored 50 rounds from
   the account's save. The previous Program Files save remained unchanged.
   Existing shared saves have no reliable account mapping and stay in place.
3. Run profile creation again. Both files kept their SHA-256 checksums.

Local evidence in `../lane-scratch/B4138b/` includes `uart.log`,
`fps-enabled.png`, `relaunch.png`, `personal-save.png`, `spent.png` and
`personal-load.png`. GNOME cached the settings-only entry during the live
update. The save test used gtk-launch with the final desktop entry, verified
byte-for-byte against the built image. B4139 checked both arguments on a fresh grid launch.

### B4155 Desktop regression check, 2026-12-12

The x64 GNOME desktop and Wine conformance boots used the same ISO from
4ea542126. On four vCPUs with Venus and the release runtime, GNOME Files
and Wine WordPad ran together. WordPad copied and pasted text, saved
Documents/b4155.rtf, started a blank document and reopened both lines.
DOOM Retro launched from the app grid into Freedoom Phase 2. Keyboard
movement and mouse turning changed the view independently.

The WAV peaked at 7055 during menu navigation. The movement and turning
interval was silent. PipeWire reported one broken pipe. Retest with a
known sound cue before signing off on gameplay audio. Gamepad and Office
remain unverified here. See `../lane-scratch/B4155/apps/` for readback.png,
game.png, moved.png, turned.png, marks.tsv, audio.wav and tested.sha256.

### B4139 D3D11 on Venus, 2026-12-12

On hosts whose virglrenderer lacks VK_KHR_load_store_op_none or
VK_KHR_maintenance6, run `bash tools/build-venus-renderer.sh` once. It builds
the pinned virglrenderer 1.3.0 library and render server with Meson and
Ninja against host EGL, GLX, GBM, libdrm, epoxy and Vulkan development files.
Both live under `~/.local/lib/oxide/venus`. Only QEMU Venus launches use
this directory. Stage the manifest's DXVK 3.2 archive in the Windows app
cache. Warn the operator before `make qemu-x86-games GAMES_SMP=4`.

The headless GNOME run on 24794b79f9 with the B4139 host and image changes
used four vCPUs, release runtime 1dd4808d and the RTX 4090. Evidence lives in
`../lane-scratch/B4139b/` (UART, QEMU logs, PNGs, captured samples).

- The guest reported both Vulkan extensions. On a fresh grid launch DOOM
  Retro created a D3D11 device at 11_1 and presented without SetRotation
  errors or a D3D9 reset. F2 saved in the account profile, Ctrl fired
  and mouse movement turned the player. In a separate diagnostic launch
  through the same desktop entry, F3 restored the map. `hud-load.png`
  shows DXVK 3.2, D3D11 FL11_1 and Venus on the 4090 during play. The
  diagnostic HUD is absent from the shipped entry. Controller Start still
  failed (KI-2372). Display metadata lookup reported missing EDID.
- The D3D12 grid entry passed 600 frames with pixel ff00ff00 on the same
  adapter. vkQuake entered a map via the controller menu and keyboard,
  moved and turned, and the trigger changed 25 rounds to 24. Captured
  gameplay audio peaks were 7072 for Freedoom and 11579 for LibreQuake.
- GNOME Files and WordPad ran together. WordPad opened, edited, saved and
  reopened a formatted RTF from Documents. No Microsoft Office binaries
  were present. Track the shared Wine scripting failure in KI-2375.

### Compatibility snapshot, B4146

The B4140 comparison covered 262 of the 886 Wine 11.16 units available
on this host. Oxide passed 165, failed 65, crashed in 10 and timed out in
22. Stock Wine passed 244 of the same 262. Keep the original counts until
a comparable rerun. The targeted results in `scratch/winetest-matrix.md`
cover overlapping subsets and cannot be added to that total.

With the B4139 release runtime, all 91 hosted `windows_call_surface`
checks passed on B4146. The inventory found 206 of 264 ntdll service
numbers published and 434 of 1540 win32u ordinals admitted. These include
274 of 747 NtUser and 160 of 543 NtGdi entries. The other 250 ordinals
are outside both families. The counts measure routing prerequisites.
Use guest tests to verify behavior. See `../lane-scratch/B4146/windows-service-inventory.tsv`.

### B4157 foundation audit, 2026-12-12

Against release build 1dd4808d, the service inventory found 206 of 264
ntdll service numbers published and 436 of 1,540 win32u ordinals admitted,
including 274 of 747 NtUser and 162 of 543 NtGdi ordinals. The hosted
Notepad audit followed 67 modules and resolved every import, including
512 distinct ntdll and 433 win32u imports. It verifies names and dispatch.
NtGdiIcmBrushInfo was already admitted when its implementation always
returned failure. Exercise each call through its public API as well.
See `../lane-scratch/B4157/{windows-service-inventory.tsv,windows-surface-audit.md}`.

### Wine acceptance on x86-64

Run `make winetest-acceptance-x86` from the kernel working tree. The runner
builds Wine, inventories the generated DLL and program test lists, then
runs the same PE tests under stock Wine on Xvfb and in a fresh GNOME guest.
The Wine 11.16 build on this host has 886 units across 344 modules.
Use an absolute `WINETEST_OUT` to keep separate runs. The default report
is `../lane-scratch/winetest/acceptance/report.md`. Run one VM at a time.
The full command finishes the guest before starting the host comparison.
On a busy Linux workstation with systemd, a user scope can bound the job,
for example `systemd-run --user --scope -p MemoryMax=12G -p MemorySwapMax=0 make winetest-acceptance-x86 WINETEST_PARALLEL=1`.
Check available memory first. A limit exceeded during the run invalidates
the result. Serial execution also isolates desktop input tests (KI-2059).

Acceptance requires an active desktop, a fresh result for every unit on
both sides and a passing verdict for each Oxide unit. Each runtime test
must execute checks. Wine's generated structure packing tests use compile-time
assertions and require clean summaries on both systems when they report zero
runtime checks. Wine skips are counted separately. Interactive-only units
such as `cryptext:cryptext` leave acceptance incomplete in headless mode.
Record manual coverage separately. A stock failure
does not excuse an Oxide failure. Use `make winetest-x86` with
`WINETEST_MODULES`, `WINETEST_UNITS` and a scratch `WINETEST_REPORT` for
focused reproductions. Keep testing the desktop workflows above and actual
Office applications separately. A script can fail to create a COM object
even when every direct MSXML test passes (KI-2375).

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

### Execution order for native Windows integration

Start with the NT execution path shared by console programs, installers,
Office and games. Verify the x64 ABI against the staged Wine DLLs, then
fix each defect in the kernel component that owns the behavior. Run a
small desktop and ELF control after each group of fixes. A working app
can expose a missing prerequisite elsewhere. Route that failure back to
its owner before adding features that depend on it.

The [B4140 matrix](winetest-matrix.md#b4140-wine-1116-x64-2026-12-12)
records 165 passes and 97 nonpassing units in the 262-unit core and Office
run. The figures below assign each nonpassing unit to one group by module.
They measure test coverage and help order investigation. They do not count
independent causes or predict how many applications will work.

| Order | Modules | Nonpassing units |
|---|---|---:|
| 1 | KERNEL32 (19), NTDLL (14), KERNELBASE (1), ADVAPI32 (2), MSVCRT (2), UCRTBASE (3), VERSION (1) | 42 |
| 2 | USER32 (18), GDI32 (11) | 29 |
| 3 | COMCTL32 (14), WindowsCodecs (1), OLEAUT32 (1) | 16 |
| 4 | SHELL32 (7), COMDLG32 (1), OLE32 (2) | 10 |

**P0 covers process startup, memory, objects, waits and I/O.** Reproduce the specific crash
or timeout in isolation before changing the kernel. Check the packaged DLL
build ID, the ordinal, argument decoding, return convention, last error and
which owner actually ran (KI-2311, KI-2370, KI-0607). Check callback return,
thread and handle lifetime, wait cancellation, exception dispatch and process
exit across both console and desktop work (R0, R4, KI-2009, KI-2033, KI-2175).
A passing rerun must finish, release its processes and leave the desktop
usable for an unrelated PE and an ELF application. Check host and guest
memory separately (KI-2177, KI-2368). Preserve logs on interruption and
reproduce the large copy failure separately (KI-2350, KI-2376).

First reproduce the interrupted foundation units from B4140 on a fresh
guest with the same release DLLs and a single worker. Record parent and
child summaries, exit status, last assertion, guest UART and host memory.
A missing parent summary needs investigation even when the exit code is
zero. Compare with stock on the same input. A stock crash needs an
independent control before attributing it to Oxide.

Start with KI-1170. In the B4139 guest, ntdll:info lines 831–836 saw
STATUS_INVALID_INFO_CLASS and no size for SystemModuleInformation before
the process exited with 0xc0000005. The class table still rejects classes
11 and 77. Use the kernel's image and loaded module records. Verify size
queries, exact and short buffers, per-entry fields and return status.
Then isolate KI-1874. Both kernel32:module and resource reported error 193
on generated test images before the access violations. Trace image
admission before changing module or resource APIs.

Of the 32 interrupted B4140 units, 25 passed on stock, six failed checks
there and ntdll:exception crashed on both. ntdll:virtual exited zero
without a usable summary and user32:msg lacks an exit marker. See
`../lane-scratch/B4157/interruptions.tsv` and the original B4139 logs.

| Order | Work | Depends on | Evidence to move on |
|---|---|---|---|
| 1 | Establish the NT ABI, PE loader, process bootstrap, runtime DLL discovery and initial thread state alongside ELF. | Staged DLL identity and ABI checks above | Exercise all three PE launch paths, inspect the PEB and TEB, verify imports, create a child, wait for its exit code and check ELF startup and teardown on the same build. |
| 2 | Image and section mapping, page protections, process information, thread context, exceptions and unwind (KI-1874, KI-2094, KI-2049, KI-2165). | 1 | Isolate ntdll:info and virtual, then kernel32:loader, module, resource and virtual. Compare ntdll:exception separately because stock also crashed in B4140. |
| 3 | Object identity, reference lifetime, thread exit, events, APCs, cancellation and waits. | 1–2 | Exercise duplicate and inherited handles, stale handles, alertable waits, timeout vs signal and process cleanup under contention. Verify an unrelated PE and ELF still run. |
| 4 | Namespace, files, sections, registry, tokens, pipes, completion ports, AFD and services (KI-1943, KI-1963, KI-2347). | 1–3 | Check access, inheritance, close races, socket rebind, RPC, service start and stop, registry persistence and installer behavior. Retest ADVAPI32, VERSION, sc.exe and services.exe. |

Rerun kernel32:file, msvcrt:environ and misc, and ucrtbase:environ, file
and misc with isolated temporary directories. Retest timeouts separately
from wrong results. A single absent rarely used service does not block
independent work on functioning paths.

**P1 covers the shared desktop.** Retest window station, message delivery,
input and drawing against the verified kernel services. Preserve one
desktop worker for tests that change global state.

| Order | Work | Depends on | Evidence to move on |
|---|---|---|---|
| 5 | GDI bitmap storage and copy. Preserve palette indices, row order, stride and masks. KI-2180 and KI-2378 fixed. B4151 cleared the remaining DIB hash failures (KI-2167) and passed gdi32:brush. B4152 fixed header and RLE handling (KI-2392, KI-2393) and partial rows. B4153 cleared readback, blend, stretch and gradient cases (KI-2394). F1691 implemented D3DKMT memory DCs (KI-2397). Ordinary bitmap failures fell from 2,910 to 186 to 108 to zero. Wine flags seven successful rejection checks at bitmap.c:6008. Keep the fixed bitmap and test cross-page drawing and lifetime with the memory_dc probe. B4154 cleared DC bounds. B4155 fixed shared object lifetime (KI-2396). | 2–4 for handles and mapped sections | Compare pixels in both directions at 1, 4, 8 and direct color depths. Rerun windowscodecs:bitmap and gdi32:bitmap, dib and palette. |
| 6 | USER32 desktop, station, class, window lifetime and synchronous callbacks (KI-1783, R0, R1, R6). KI-2379 fixed for invalid handle queries. Retest user32:win. | 1–4 for handles, threads and callback return | Run user32:winstation, class, win and msg. Verify create, show, move, focus and destroy order, invalid handles, and a responsive second window. |
| 7 | GDI device contexts, selection, clipping, mapping, paint and invalidation (R3, R5). B4144 passes both scaled OLE raster passes. B4146 maps text, fills, region edges and strokes (KI-2004, KI-2168). Check transformed glyph outlines under KI-2385 and KI-0515. B4145 fixed RTL clip state (KI-2381), memory DC bounds (KI-2382) and transformed regions (KI-0494). B4146 passed 907 pen checks (KI-2384). B4147 fixed palette colors, flood comparisons and wide channel packing (KI-2169, KI-2387, KI-2388). B4148 fixed text masks and glyph query argument widths (KI-2386). B4149 fixed gradient coverage and indexed bulk conversion (KI-2390, KI-2391). B4150 cleared all 26 wide brushed pen failures (KI-2140). B4151 fixed monochrome blits, tagged color comparisons and DIB pattern brushes (KI-2167). DIB failures fell from 266 to 150 to 100 to 49 to 23 to zero. B4154 fixed bounds, class DC lifetime, region reuse, RTL, cached disable and virtual GDI output gamma. B4156 fixed shared DC restoration and EMF bounds for lines, rectangles and pixels. B4157 restored transformed clip playback and the short-header error (KI-2383) and exported pattern brush DIBs for recording. Follow up on resize and scroll paint clips (KI-2398), path capture, text and PlgBlt (KI-2058). Pixel format enumeration (KI-2395) depends on WGL (KI-1478). | 5 for memory surfaces, 6 for window surfaces | Rerun gdi32:dc, gdiobj, clipping, mapping, pen, path and metafile plus user32:dce and scroll. Resize and expose an editor without stale pixels. |
| 8 | USER32 queues, hooks, focus, keyboard, mouse, clipboard and DDE (R2, KI-2005, KI-2059). | 3 and 6 | Run user32:input, msg, dde, clipboard and ole32:clipboard individually. Verify Alt and scan codes, capture, focus changes, and cross-process copy and paste. |
| 9 | Text, caret, icons, cursors and display metrics (KI-1800, KI-2056, KI-2357, KI-2363). KI-2174 fixed. B4143 covers attached cursor state. Shared caret and key state remain in KI-1800. OLE icon rendering passes in B4144 (KI-2056 fixed). B4148 passed all 93 native text checks. Check hinted glyph metrics (KI-2364) and scaled bitmap colors (KI-2380). | 5, 7 and focus from 8 | Rerun gdi32:font, user32:text, edit, cursoricon, monitor and sysparams, windowscodecs:bitmap and oleaut32:olepicture. Check legible text, toolbar icons and selection. |
| 10 | Common controls, menus and dialogs (S6, S10). | 6–9 and activation contexts | Retest user32:dialog, combo, menu and static, all 14 failing comctl32 units starting with syslink and edit, then comdlg32:filedlg. Open, edit, save and reopen a formatted RTF from the desktop. |

**P2 covers services and application workflows.** Exercise COM activation,
RPC, service startup and installer behavior before full Office workflows.
Reproduce game and desktop failures on the same kernel and root image.

| Order | Work | Depends on | Evidence to move on |
|---|---|---|---|
| 11 | Shell and Office. Resolve storage and activation (KI-2348, KI-2375), then associations, file operations and shell execution. | 4, 8–10 | Repeat activation through cscript and direct COM separately. Retest all seven shell failures and storage32. With licensed media, install and launch actual Office apps, edit, save, reopen, copy between apps and restart without per-app overrides. |
| 12 | Games. Start HID and Raw Input after row 8. Exercise DXVK, Vulkan, vkd3d, sound and MIDI (KI-2372, KI-1840, KI-2374, KI-2377). | 7–8, device discovery and Linux GPU ownership | Compare llvmpipe and Venus logs, check submission completion, then run the full desktop acceptance table in section 1. Test real controller input, audible playback and clean exit. |

**P3 closes remaining coverage.** Reconcile every outstanding S and R item
in [the integration checklist](windows-integration-plan.md) with current
owners. Inventory the full service catalog again, including unsupported,
stubbed and forwarded operations. Retire duplicate owners after all callers
migrate. Treat ring-0 drivers as a separate design decision before loader,
IRQL, I/O cancellation, device binding and unload work. Retain Linux GPU
ownership. Run the full Wine suite, account for every skip and interactive
case, exercise actual products, verify both architecture builds and run the
Linux and Windows performance comparisons last.

**Iteration rule.** Start with the smallest failing hosted case and its
opposite control. Reuse one build for a focused group of related Wine units.
Use a single desktop worker for tests that touch global state. Save the
before and after counts, logs and application evidence. Repeat the 262-unit
comparison after a group of fixes. Run the full inventory at integration
milestones. A passing subset cannot close full acceptance.

### Work by subsystem

| Status | Branch | Item |
|---|---|---|
| DONE | F1680-native-pe-exec | Native PE start: kernel PE format, kernel-mapped ntdll, one door for every start. Retire the Linux helper launcher and the `.exe` binfmt rule. Closes KI-1653. |
| DESIGN | — | Ring-0 driver support: `.sys` loader, ntoskrnl/HAL export surface, IRQL, per-device ownership policy (GPU decided: Linux). Designed with the owner before any lane. |
| IN PROGRESS | F1682, B3957, B3958, B4137–B4139 | D3D11 presentation verified (KI-2371). Resolve DOOM Retro HID input (KI-2372), retest latency (KI-1840), then verify both games on the visible desktop with speaker playback. Warn the operator first. |
| TODO | — | Second wineserver audit pass: window, queue, hook, clipboard, class, winstation, input. Then fix lanes for it. |
| DONE | F1681-shared-image-pages | KI-1640 image map address and mapping info: per-image address from the image ranges on the image's mapping record, held by sections and views (vm_file), released with the last; pe_image_info, version, name, export name. Placement at the map address not adopted (KI-1677). |
| DONE | B3936-nt-unify-loader-remnants (#8073) | KI-1647 (unreachable library routines and kernel LdrLoadDll), KI-1648..1651 (exec details, debugger probe). |
| TODO (Linux) | — | KI-1652 autofs automount on mount roots: Linux VFS defect (core change approved 2026-12-05). |
| TODO | — | Absorb Wine into oxide (Rust), piece by piece. |
| DONE | F1681-shared-image-pages | KI-1668 shared image pages: views map the image file's pages privately (CoW), private pages only where the file page is not the view page (fixups, boundaries, misaligned spans); private read fault maps the resident cache page (KI-1675). |
| TODO (last) | — | Benchmark against Linux + Proton: same VM size, same Venus GPU, same game and benchmark, once on stock Fedora with Proton and once on oxide. Measure FPS, frame-time spikes, load time, input latency and memory. Decides where the Rust rewrite goes: core (ntdll, win32u unix half, input/drivers) in Rust, upstream Wine for the long tail. |

### Kernel integration sequence

The desktop goal is one acceptance test. Track full x64 integration here. Use
`scratch/windows-integration-plan.md` as the historical checklist and reconcile
its S and R entries against current code. Record defects in `scratch/known_issues.md`
and guest results in `scratch/winetest-matrix.md`. Keep a failing control and
a passing rerun for each fix. An untested path remains open.

| Status | Branch | Scope and exit test |
|---|---|---|
| DONE | B4134-nt-apc-alertable-wake | KI-2185 (f4ef714ac). All user APC producers respect alertable waits. Exercise ordinary lock sleeps, dispatcher waits and I/O completion. |
| DONE | B4134-nt-apc-alertable-wake | KI-2370 baseline. Against workstation windows-release build 0e135f4e, 204/264 ntdll service numbers published and 434/1540 win32u ordinals admitted. Run `OXIDE_WINDOWS_SURFACE_GATE=1 cargo test -p syscalls --test windows_call_surface inventory_all_stubs` with staged PE modules to regenerate `target/windows-service-inventory.tsv`. |
| DONE | B4134-nt-apc-alertable-wake | All 15 names from KI-0731 now have mappings, including the five debug services. KI-0738 and KI-0741 counted 107 and 97 missing numbers in older builds. KI-2370 measures 60 today. |
| IMPLEMENTED | B4135-nt-thread-alerts | NtAlertThread and NtAlertResumeThread. 206/264 ntdll numbers published. Verify handle access, invalid count output, nested suspend depth and alert order in a native guest. |
| PARTIAL | B4136-win32k-keyboard-routing | KI-0607. Removed seven duplicate legacy claims. Keyboard state (4), device context (3) and legacy (39) share no ordinals with one another. Verify the remaining families before claiming unique ownership across the chain. |
| ONGOING | — | KI-2370. Extend the routing audit to input, messages and clipboard (KI-0607). Prioritize missing operations exercised by Office and the desktop tests. Map each missing, stubbed or forwarded operation to an owner and issue. Retire each bridge once all callers pass against the kernel owner. |
| TODO | — | Verify PE launch through all three doors alongside ELF. Check process and thread creation, exceptions, suspend, teardown, handles, tokens and section lifetime under contention. Obtain per-change approval for MM work. |
| TODO | — | Exercise namespace, registry, files, pipes, completion ports and AFD through the same handles. Reconcile KI-1943 against current socket code. Test cancellation, timeout and close races. |
| TODO | — | Reconcile second audit fixes including B3964 and B3965. Verify one Win32k owner for windows, queues, hooks, clipboard, classes, stations, input and GDI resources across processes. |
| TODO | — | Reproduce Office sweep failures by unit. Start with COM and crashes. Separate guest memory pressure from assertion failures using logs and PID evidence. Rerun the full matrix and account for every remaining failure. |
| TODO | — | Verify both games and D3D12 against section 1. Record input, audio, rendering and exit results on current main. Run dual-architecture regressions and the final benchmark. |
| DESIGN | — | Agree the driver contract with the owner before implementation. Verify native driver load, device ownership, I/O, cancellation and unload with Linux retaining the GPU. |

### Win32k inventory by export prefix

B4135 measured the workstation PE catalog (build 0e135f4e). Count
`NtGdiDdDDI` separately before grouping the remaining `NtGdi` names.
These counts describe argument admission. Check the router and behavior
separately before closing any issue.

| Export prefix | Admitted | Missing |
|---|---:|---:|
| NtUser | 274 | 473 |
| NtGdiDdDDI | 0 | 194 |
| Other NtGdi | 160 | 189 |
| NtDComposition | 0 | 59 |
| NtDxgk | 0 | 36 |
| NtMIT | 0 | 31 |
| NtRIM | 0 | 25 |
| NtFlip | 0 | 22 |
| NtModerncore | 0 | 16 |
| Remaining prefixes | 0 | 61 |
| Total | 434 | 1106 |

## 5 Done so far

| PR | What |
|---|---|
| #8041–#8051 | First wineserver audit pass: 218 of 226 divergences fixed in the kernel NT layer. |
| #8052 | binfmt_misc (Linux-shaped) and the fake in-kernel ntdll deleted. Its `.exe` routing through binfmt_misc is replaced by F1680. |
| #8039 | Gamepad reaches vkQuake. |

## 6 Open decisions

- Decided: the GPU is owned by Linux (virtio-gpu/Venus).
- Decided: system folder `/windows/c/windows/system32` (`C:\windows\system32`), defined once in `winlayout`.
