# Native Windows compositor bridge

Status: FROZEN
Date: 2026-09-07
Depends on: 25, 31ab, 31fj, 31fk, 31fl, 52, 53

## Contract

Native Windows GUI applications must appear as ordinary desktop-managed windows.
GNOME, KDE and JWM are supported desktop/window-manager targets; NT semantics
must not depend on a particular desktop shell. The X11 backend uses the active
X server, including a desktop's XWayland server. Native Wayland requires its
own protocol backend; XWayland acceptance does not establish native Wayland
support. GNOME remains the initial integrated Notepad acceptance environment. It
uses the session DISPLAY and authorization, never a private desktop or direct
scanout overlay. Linux socket and graphics facilities provide transport and
presentation; the kernel's existing USER32/GDI owners retain Windows semantics.

The native side of a parentless start (`31e§6`) supplies a connected AF_UNIX stream endpoint capability to the
native process. Binding validates the endpoint and associates it with the
canonical ThreadGroup. No global writable rendezvous or guessed process IDs
authenticate clients. Endpoints and workers terminate with process teardown.

## Ownership and protocol

The syscall shared crate owns a versioned, little-endian framed protocol.
Every header, opcode, payload length, dimension, stride, coordinate and pixel
extent is checked before allocation or access. Explicit finite frame and queue
limits apply to both userspace and kernel, including socket buffering. Partial
reads/writes, interruption, malformed input and EOF are normal error paths.
Backpressure must not silently acknowledge an unpresented frame as success.

The syscalls compositor module owns transport lifetime, bounded immutable
outbound records, monitor snapshots and event delivery through the existing GUI
owner. No GUI, GDI or scheduler spinlock may be held across socket I/O. The
protocol carries owned pixel bytes; it never transports raw kernel or userspace
pointers. Pixel format and row layout are explicit on the wire.

A frame carries the pixels it changed, not the surface. Its payload states the
surface extent, the stride of the sub-image it carries and the rectangle that
sub-image covers; admission requires the rectangle inside the surface, a stride
at least its own row, and a byte count equal to that stride times the
rectangle's height. The backend retains the surface and applies each sub-image
at its own origin, so a repaint neither re-expands a whole surface nor copies
one: a caret composites into the tile as it is assembled. A first paint whose
damage is the whole window is the whole window, and costs what it covers.

The userspace windows-compositor owns only HWND-to-XID presentation mappings,
X11 connections, images and event translation. It does not duplicate class,
window procedure, message queue, focus or Windows object ownership semantics.
Window geometry permits zero width/height: Notepad creates its status-bar child
as 0x0 before layout (Wine programs/notepad/main.c). Monitor workareas and pixel
frames still require positive extents. X11 storage may need a private minimum
1x1 backing window, but a logically zero-sized HWND remains unmapped and must
not report that backing size as its Windows geometry. Child HWNDs use their
parent XID; owned top-level popups use transient ownership instead of parenting.
Creation, visibility, title, geometry, pixels and destruction flow from the
canonical kernel window owner. Configure, key, pointer and close events
return to that owner. Keys carry the physical scan code (E0/E1 prefix pages),
the previous-state bit and the lock keys the display had on, never a virtual
key or text. The virtual key comes from the keyboard layout of the thread the
key reaches; the kernel builds one layout per keymap group from the keymap
record (opcode 0x10a, HWND zero) the backend sends before its first key and
again when the group in effect changes. Characters come from the application's
TranslateMessage over the thread key state and layout, never from the backend
(opcode 0x104 unassigned). A WM_DELETE_WINDOW request becomes a Windows close
request, not an unconditional process kill. Stale handles/events are rejected.

Reparent opcode9 carries canonical native-parent HWND u64 (zero means desktop)
and parent-relative window Rect16. Canonical SetParent commits before publication
after releasing GUI locks. Backend reparents the existing XID with a checked
request, retains its surface/descendants and updates its presentation parent.
Style bits cannot substitute for the current parent after creation. Failed X
reparenting refuses acknowledgement; unknown parents never become desktop.
Hosted real-X-server regression moves a combo list outside its former parent,
checks actual server parentage and visible pixels, then reparents it back.

## Caret presentation

Caret presentation uses outbound opcode 8: generation u64, window-frame Rect
(16 bytes), visible u32 (0/1), format u32 (1=RGB-XOR), followed by tightly packed
little-endian u32 RGB masks only when visible. Generation is nonzero; visible
rectangles are positive, masks have zero upper byte, and mask storage is bounded
to 256 KiB. Hidden records contain no mask. No pointers or bitmap handles cross
the wire. The canonical GDI/caret owner resolves bitmap pixels, client mapping,
visibility and blink phase; each phase publishes a snapshot outside GUI locks.

The backend retains a surface and a presentation snapshot per existing HWND/XID
mapping. It composites RGB XOR against pristine window pixels for every repaint,
preserving alpha and row padding. Hide/move restores the old footprint from
those pristine pixels. Older generations are ignored; equal-generation ordered
erase/paint updates remain valid. Destruction removes the presentation snapshot.
No backend caret timer or duplicate Windows hide-depth/focus state exists.
Caret ACK acknowledges accepted presentation configuration; when no base frame
exists it remains pending until that frame arrives, never fabricates background
pixels, and does not count as a presented-frame milestone.

## Desktop focus

Focus events use backend opcode `0x108`, nonzero canonical top-level HWND,
and exactly one little-endian `u32 active` (`0` deactivate, `1` activate).
No raw X11 focus detail/mode values cross this boundary. Child XID focus maps
to its top-level HWND; internal ancestor/descendant focus changes do not imply
desktop deactivation. Unknown values and malformed lengths are rejected.

The canonical window owner stores active top-level and remembered descendant
focus. Activation preserves an existing descendant focus or restores a live
remembered descendant; otherwise it focuses the top-level window. Deactivation
clears current focus and preserves the descendant for later activation. Stale
deactivation for a different active top-level is an accepted no-op. Destruction
clears active/remembered references. Activation emits WM_NCACTIVATE/WM_ACTIVATE;
activation-thread changes emit WM_ACTIVATEAPP to those threads' top-level
windows, with the known peer thread ID (zero for an external desktop peer);
focus changes emit
WM_KILLFOCUS/WM_SETFOCUS. Queue capacity for every affected owner thread is
checked before state or messages mutate. Duplicate focus records are idempotent.
GUI wakeups occur after unlocking; focus never kills the process or disconnects
a healthy bridge merely because the event is unsupported by an old path.

## Desktop geometry

The backend reports actual connected-screen/monitor geometry and the current
desktop's EWMH _NET_WORKAREA, observing changes to desktop and workarea
properties. These snapshots feed native default placement and screen metrics.
Missing, malformed or disconnected desktop data is unavailable, not a fabricated
fixed rectangle. A snapshot is scoped to its bound desktop connection.

## Launcher and image

The ordinary make qemu-x86 image includes the bridge, its dynamic dependencies,
Notepad and the existing Windows runtime/catalog. The session's display owner
(`31e§6`) starts the bridge with the user's graphical session and binds it to the
session desktop, which every Windows process of the session joins. Failure identifies the missing bridge/session
dependency instead of claiming a successful window. No separate manual image
assembly is required to test Notepad.

Image assembly finishes with a read-only payload gate: required display owner/bridge,
PE32+ AMD64 Notepad, native ELF64 AMD64 pair, defined native thread-attach export,
catalog links and desktop/MIME launch targets. Native pair bytes must match the
selected staging inputs; file presence or timestamps do not establish provenance.
Any gate failure fails assembly before reporting the image ready.

Destruction publication removes descendant display windows before ancestors;
callback traversal remains parent-first. Thread-exit cleanup already supplies
dependents first. A parent display Destroy removes its remaining X subtree.
Commit opcode10 (empty payload) ends one window's paint burst. The kernel
output pump is its only producer: the idle flush (thread waits for messages)
sends, after that pass's frames, one Commit per window that sent a frame since
its last Commit; busy-grace flushes never commit. A refused Commit stays owed.
A top-level XID maps only on a complete picture: its retained surface holds
every pixel of its extent, or holds presented pixels and a Commit has arrived
since its extent last changed. Creation with WS_VISIBLE, Show, Configure and
partial frames leave an incomplete top level unmapped; the frame or Commit
completing it maps it, and the map replays everything retained for the top
level and its visible descendants. One map owner serves every map site.
Top levels carry background pixel 0, north-west bit gravity and no backing
store; child XIDs keep background None and map without a frame of their own.
Before a managed (non-override-redirect) map request the top level and its
visible descendants take their retained surface as background pixmap
(ParentRelative for a child holding nothing); MapNotify restores the plain
backgrounds. A resize keeps the north-west pixels both extents share.
Show of a complete window replays its retained coverage before acknowledgement; gaps
remain application-owned and exposure requests still reach the paint owner.
Partial coverage alone never turns successful mapping into a refusal.
New frame drawing includes visible native descendants; its exact clipped coverage
updates their existing retained images using accepted native child geometry.
Hidden child branches retain their previous pixels. Show, Expose and caret
restoration clip children so ancestor replay cannot erase newer child drawing.
A top level's Expose series is collected until its count reaches 0; the held
bounds are then restored for the top level and every visible descendant in one
batch, so a newly viewable window never shows child storage or unanswered bands.
Transient frame patches prepare storage before retained pixels change; no
parallel window or paint-state registry.
Image tiles use checked X11 requests submitted as one batch before completion.
Every tile result is consumed before Frame acknowledgement; an earlier error
cannot be hidden by a later success. A rejected draw returns failure with
HWND/X11 sequence/resource/error/opcode diagnostics. Connection loss also
fails completion. No per-tile submission wait or persistent request registry.

## Icons

Icon opcode11 carries a top level's icon images in `_NET_WM_ICON` layout: per
image u32 width, u32 height, then width*height little-endian ARGB u32 pixels,
rows top down; empty payload = no icon. Edges are 1..=256, at most four images.
The kernel publishes when WM_SETICON's default handling installs an icon on a
top level, and on a top level's first showing (one publication until an
installation replaces it); a child publishes nothing. Each kind resolves
through the given icon, WM_GETICON, the class icon, then (large only) the stock
window logo. Colour bitmaps read back as 32-bit rows; with no alpha anywhere,
a clear AND-mask bit is opaque. The small image follows only when its size
differs. A monochrome icon or an image over the edge bound publishes nothing.
The backend replaces `_NET_WM_ICON` (CARDINAL/32) on the window's XID and
deletes it for an empty record. Hosted real-X-server regression reads the
property back on a second connection.

## Extended frame

| Item | Contract |
|---|---|
| Edge | `DwmExtendFrameIntoClientArea` issues tagged service `DwmExtendFrame` (603) with `(hwnd, left, right, top, bottom)` in MARGINS order; null margins = `E_INVALIDARG`, unknown window = `E_HANDLE` |
| Store | Margins live in the window record's attributes; dropped with the window |
| Band | Per side: nonclient inset of the client rectangle + margin; any negative margin = whole surface; all zero = none; top levels only |
| Wire | ExtendedFrame opcode12, 20 bytes: u32 kind (0 none, 1 band, 2 whole), u32 left, top, right, bottom insets from the surface edges; kinds 0/2 carry zero insets |
| Publication | On the call, at creation before visibility, after each geometry publication |
| Pixels | Frame payloads carry the surface's own alpha byte; GDI drawing leaves it zero |
| Composition | Inside the band: premultiplied source-over onto the desktop header-bar colour (focused `#ffffff`, unfocused `#fafafb`); outside: opaque. The band is in top-level coordinates and covers child windows' pixels too. Band or focus change re-puts every held surface of the tree |

## Layered opacity

| Item | Contract |
|---|---|
| Source | `SetLayeredWindowAttributes` stores colour key, alpha and flags in the window's attributes and sets `WS_EX_LAYERED` |
| Value | `LWA_ALPHA` on a `WS_EX_LAYERED` window: `0x01010101 × alpha` (0 fully transparent); otherwise opaque `0xffffffff` |
| Wire | Opacity opcode15, 4 bytes: u32 opacity |
| Publication | At creation before visibility when not opaque; after each `SetLayeredWindowAttributes`; when `WS_EX_LAYERED` changes |
| Display | `_NET_WM_WINDOW_OPACITY` CARDINAL on the window; opaque removes it |
| Colour key | Not composed (KI-1730) |

## Window-manager state

| Item | Contract |
|---|---|
| Fullscreen | A top level whose rectangle covers the monitor it overlaps most (else the primary): `_NET_WM_STATE_FULLSCREEN`; maximized instead with a caption and `WS_MAXIMIZE`; none while minimized |
| Maximized | `WS_MAXIMIZE` off a covering rectangle: `_NET_WM_STATE_MAXIMIZED_VERT`/`_HORZ` |
| Decorations | `_MOTIF_WM_HINTS` decorations: none for `WS_EX_TOOLWINDOW`/`WS_EX_LAYERED` or without a full caption; else title, border, plus menu/minimize/maximize per `WS_SYSMENU`/`WS_MINIMIZEBOX`/`WS_MAXIMIZEBOX` |
| Wire | WmState opcode16, 8 bytes: u32 state (1 fullscreen, 2 maximized), u32 decorations; unknown bits refused |
| Publication | Top levels at creation before visibility and after every committed application position |
| Display | Managed windows only. Unmapped: `_NET_WM_STATE` property replaced; mapped: one `_NET_WM_STATE` client message per changed member; hints always replaced |

## Verification

Position opcode 7 carries 16 bytes: insertion HWND u64, flags u32, reserved
u32=0. Flag 1 supplies insertion ordering, flag 2 requests activation; no other
bits are valid. Without ordering, insertion is zero. Insertion values 0/1/-1/-2
mean top/bottom/topmost/not-topmost; other values identify a canonical sibling.
Kernel commits canonical ordering before sending. A child XID is placed below
its preceding sibling inside its parent XID. Top-level order is the window
manager's: a top-level becoming top/topmost/not-topmost requests a raise with
no sibling, a top-level sibling or bottom insertion sends no stacking request,
and topmost travels as EWMH state. X11 stacking errors remain refusals.
Backend diagnostics retain sequence/HWND/error, and stacking errors include
XID/HWND/sibling/mode. Each create/map/unmap/configure/reparent/destroy
request and each map/unmap/reparent/destroy/configure notification writes one
`windows-compositor: present` stderr line naming HWND and XID; a reparent
away from root names the frame's geometry; configure lines are bounded. Request handling lives in
`windows-compositor/src/x11/position.rs`.
Acknowledgement means request submission succeeded, not that the window manager
granted focus. Actual focus remains an incoming Focus event.

Hosted protocol tests cover malformed headers, unknown versions/opcodes, length
and pixel overflow, fragmented records, bounded queues, EOF and disconnect.
Transport and GUI tests exercise actual production integration hooks, process
ownership and cancellation; negative controls demonstrate rejected inputs.
Backend tests cover window mapping, title, frame conversion and event decoding.
Both kernel architectures must compile. The integrated acceptance gate requires
a real GNOME-managed Notepad window, visible text entered through desktop input,
normal close and clean exit. Unit tests or a raw framebuffer rectangle do not
substitute for that acceptance result. No boot is needed before implementation
and nonboot gates are ready.

Native acceptance requires an observed desktop frame acknowledgement in
addition to PE entry, native attachment, creation, message/paint activity and
the screenshot/input/exit checks. Wine server entry remains evidence for the
Wine-server path, not a prerequisite for the native compositor path. Creation
callbacks can paint synchronously, so event observation must not suppress a
valid paint solely because the message-loop or creation-completion marker has
not yet occurred.

## Reference basis

Local Wine win32u window/message behavior, Linux AF_UNIX socket lifetime and
backpressure, and installed XCB xcb.h/xproto.h APIs provide the implementation
reference. EWMH desktop properties and X11 WM_PROTOCOLS govern the backend,
without extending those properties into invented Windows semantics.

## 10

- `OXIDE_COMPOSITOR_READBACK=1` enables diagnostic X-server GetImage after each accepted Frame. Disabled by default; one read round trip and O(damage pixels) comparison per observed frame. Frame acceptance, pixels, coverage and input handling remain unchanged.
- Compare RGB pixels with retained damage plus current caret overlay; ignore unused alpha bits. Match reports HWND/damage/pixel count; mismatch reports count and first (x,y,expected,actual). Unavailable/unmapped/unsupported-format reads report their error separately and never count as matches.
- Readback establishes only the X drawable boundary at that frame, not later desktop composition or physical scanout. Occlusion can affect accessible pixels. Mismatches require investigation; unavailable diagnostics do not establish failed application drawing.
- Hosted real-X-server checks exercise the actual accepted-Frame hook, disabled mode, mapped child drawable coverage, independent server pixel corruption, unheld coverage and unmapped windows. Removing the hook must fail observation counts.
- Hosted real-X-server check: created-visible, shown and owned-popup top levels are not viewable before their first frame, then show exactly it; an undrawn child shows its parent pixels.
