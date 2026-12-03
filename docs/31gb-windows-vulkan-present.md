# Windows Vulkan surface and present

FROZEN 2026-12-03. Dep:`31ga`,`31fj`,`31fl`,`31gd`,`31y`,`45`,`52`,`53`.

A 64-bit Windows Vulkan program presents through the upstream Wine Vulkan
stack onto a native X11 window that the canonical window owner binds to its
HWND and the display bridge places over the client area.

## 1 Ownership

| Layer | Owner | Holds |
|---|---|---|
| `vulkan-1.dll`, `winevulkan.dll`/`.so` | upstream Wine | ICD thunks, dispatch, object wrapping |
| `win32u.so` (Unix ABI every Unix library links) | Oxide build of the upstream Vulkan layer (`tools/wine-patches`) | instance/device/swapchain wrapping, surface→client-surface link, present bookkeeping |
| Window facts (validity, client/present rect, DPI) | kernel window owner, through the same win32u services the PE side calls (`31y§2` NT entry) | nothing cached in `win32u.so` |
| Surface binding | kernel window record (`ipc::win32_window` client surfaces) | XIDs bound per HWND, ≤8, released with the window |
| Placement, size, stacking of the client window | `windows-compositor` (`31gd`) | XID→HWND map for client surfaces |
| Pixels | Mesa WSI (Xlib surface: DRI3/Present) | swapchain images |
| Host Vulkan | guest `libvulkan.so.1` → Mesa (Venus on virtio-gpu, `45`) | device |

- The kernel is the window system: `win32u.so` carries no window, DC, class or message state and loads no user driver. The X11 and Wayland user drivers are not built.
- One geometry owner: the kernel publishes every placement; the display alone moves the client window; the creating library never configures it after creation.
- Linux shape mirrored: an X client window per GL/Vulkan drawable, reparented into the toplevel's window and kept at the client rect by the window manager side (the X11 user driver's client window in upstream Wine), with the window manager role split as kernel decision + display execution.

## 2 Client surface

| Step | Actor | Rule |
|---|---|---|
| create | `win32u.so` | session display (`DISPLAY`) opened once with thread support; InputOutput override-redirect 1×1 child of the root, unmapped; server round trip completes before bind |
| bind | kernel, tagged service 604 `(hwnd, xid, 1)` | admission order: handle → XID (nonzero, ≤32 bit) → state (0/1); XID bound to at most one window of the process; ≤8 per window; window must be the caller's |
| place | kernel → compositor opcode 13 `Place{xid, client rect in window coords}` | sent on bind and after every committed position from either origin; ACKed; refused placement rolls the binding back and bind fails |
| adopt | compositor | checked reparent into the HWND's XID, configure x/y/size + stack Above, map (unmap when client area empty); an XID the compositor presents itself is refused |
| show | compositor | a placed surface's rect counts as the window's drawn pixels for the `31gd` complete-picture map rule; placing a surface that completes a requested-visible top level maps it |
| surface | `win32u.so` | `vkCreateXlibSurfaceKHR` on the XID; presentation support = Xlib presentation support for the root visual |
| release | `win32u.so` → kernel 604 `(hwnd, xid, 0)` → opcode 13 `Detach` | compositor unmaps and reparents to root; creator destroys the XID after |
| window destroyed | compositor | bound XIDs parked unmapped at the root before the HWND's XID is destroyed, so the swapchain outlives the window as a detached surface; kernel forgets bindings with the window record |

| Status | Cause |
|---|---|
| `STATUS_INVALID_HANDLE` | handle outside window space, or not a window of the caller |
| `STATUS_INVALID_PARAMETER` | null or >32-bit XID, state ∉ {0,1} |
| `STATUS_OBJECT_NAME_COLLISION` | XID already bound |
| `STATUS_NOT_FOUND` | release of an unbound XID |
| `STATUS_QUOTA_EXCEEDED` | window already holds 8 |
| `STATUS_UNSUCCESSFUL` | display refused placement |

Opcode 13 payload: u32 xid, u32 state (0 detach, 1 place), Rect16 client rect
(i32 x,y; u32 w,h) in the window's own coordinates; detach carries a zero rect.

## 3 Unix-library ABI

`win32u.so` exports only what shipped Unix libraries import, each answered by
the kernel or the kernel-published state:

| Export | Source |
|---|---|
| `__wine_get_vulkan_driver` | upstream Vulkan layer over the driver of `§2` |
| `NtUserCallHwnd`, `NtUserCallHwndParam`, `NtUserCreateWindowEx`, `NtUserDestroyWindow`, `NtGdi*` used by Unix libraries | NT entry, win32u ordinal service, Windows-order argument array |
| `GetStockObject` | process GDI shared handle table, read as the PE side reads it |
| `__wine_get_opengl_driver` | NULL: no OpenGL drawable owner (ledger) |
| D3DKMT shared-object helpers | refuse: no D3DKMT object owner (ledger) |

The runtime build fails unless `win32u.so` exports the Vulkan entry and not the
stock user-driver registration.

## 4 Tests

- Protocol: opcode 13 round trip, null XID, unknown state, stray detach rect, oversize/wrapping rect, bad lengths.
- Window record: bind/unbind, cross-window collision, limit, death with the window, client rect in window coordinates.
- Service: admission order, status per refusal, placements follow the committed client rect.
- Compositor (Xvfb, second X client as creator): adoption into the HWND's XID, follow/hide/re-show, refusal of own XIDs and vanished XIDs, park on window destroy, detach.
- Guest: a PE32+ program creates a window, Win32 surface and FIFO swapchain, clears and presents 900 frames on the Venus device; screenshot shows the colour in the window's client area.
