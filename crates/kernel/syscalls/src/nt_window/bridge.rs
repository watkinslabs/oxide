//! Canonical HWND snapshots and compositor event delivery; no backend window registry.
use alloc::vec::Vec;
use ipc::win32_window::{self as gui, WindowId, WindowManager, WindowRect, WinMessage};
use syscall::nt_compositor::{self as wire, Opcode, Record};

#[cfg(test)]
use gui::{WM_MOVE, WM_SIZE};
use gui::kbd_layout::Layouts;
use super::key_message::SysKeyLatch;
#[cfg(test)]
use super::key_message::KEY_ALT;
const KEY_EXTENDED: u32 = 1 << 24;
// Wire modifiers use the key-lParam previous-state bit only. The Alt context
// bit and the extended bit are this side's own: the keyboard source reports a
// physical key, and the layout and key state that decide them are here.
const KEY_PREVIOUS: u32 = 1 << 30;
const KEY_RELEASE: u32 = 1 << 31;
#[path = "bridge/key.rs"]
mod key;
const POINTER_FLAGS: u32 = 0x007f;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Snapshot { rect: wire::Rect, parent: u64, title: Vec<u8>, visible: bool, ready: bool, displayed: bool,
    /// A top level's extended-frame band, absent when it stored no margins.
    extended: Option<wire::extended_frame::ExtendedFrame>,
    /// Constant opacity (`wire::OPAQUE` unless layered with an alpha).
    opacity: u32,
    /// Styles and whether the desktop is the parent: a top level's
    /// window-manager state is decided from them (`wire::wm_state`).
    style: u32, ex_style: u32, top_level: bool }

fn window(hwnd: u64) -> Option<WindowId> { WindowId::from_raw(u32::try_from(hwnd).ok()?) }

fn wire_rect(rect: WindowRect) -> Option<wire::Rect> {
    let rect = wire::Rect { x: rect.left, y: rect.top,
        width: u32::try_from(rect.right.checked_sub(rect.left)?).ok()?,
        height: u32::try_from(rect.bottom.checked_sub(rect.top)?).ok()? };
    rect.validate_window().ok()?; Some(rect)
}

/// A child rectangle is kept relative to its parent's client area, so it is
/// presented at the parent's client origin. A parent whose client area starts
/// at its window's top - one with nothing in its nonclient band - moves
/// nothing. # C: O(N_windows)
fn parent_client_origin(state: &WindowManager, record: gui::WindowRecord) -> (i32, i32) {
    let Some(parent) = record.parent else { return (0, 0); };
    let (Some(window), Some(client)) = (state.rect(parent), state.client_rect_raw(parent)) else { return (0, 0); };
    gui::nonclient_create::client_origin(window, client)
}

/// Report one published window name: how many units the manager held and the
/// bytes that reach the desktop. Bounded, because a name is published on every
/// title change and a burst must not become the log.
/// # C: O(reported bytes)
#[cfg_attr(not(feature = "debug-wintrace"), allow(unused_variables))]
fn trace_title(hwnd: u64, units: usize, title: &[u8]) {
    #[cfg(feature = "debug-wintrace")] {
        const MAX_REPORTED_TITLES: u32 = 64;
        static REPORTED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
        if REPORTED.fetch_add(1, core::sync::atomic::Ordering::Relaxed) >= MAX_REPORTED_TITLES { return; }
        klog::write_raw(b"[WINDOWS-TITLE] hwnd="); klog::write_hex_u64(hwnd);
        klog::write_raw(b" units="); klog::write_hex_u64(units as u64);
        klog::write_raw(b" bytes="); klog::write_hex_u64(title.len() as u64);
        klog::write_raw(b" text=");
        for byte in title.iter().take(48) { klog::write_raw(&[if byte.is_ascii_graphic() || *byte == b' ' { *byte } else { b'.' }]); }
        klog::write_raw(b"\n");
    }
}

/// Owned copy; caller releases GUI lock before encoding or transport. # C: O(windows + title)
pub(super) fn snapshot(state: &WindowManager, hwnd: u64) -> Option<Snapshot> {
    let window = window(hwnd)?;
    let record = state.get(window)?;
    let title = wire::title::encode_title(state.text(window)?);
    // The window name a desktop shows comes from here and nowhere else, so
    // when it is wrong on screen this line says whether the kernel held it.
    trace_title(hwnd, state.text(window).unwrap_or(&[]).len(), &title);
    let (dx, dy) = parent_client_origin(state, record);
    let rect = state.rect(window)?;
    let own = rect;
    let rect = WindowRect { left: rect.left.checked_add(dx)?, top: rect.top.checked_add(dy)?,
        right: rect.right.checked_add(dx)?, bottom: rect.bottom.checked_add(dy)? };
    let parent_rects = record.parent.and_then(|parent| state.rect(parent).zip(state.client_rect_raw(parent)));
    super::geom_trace::line(b"snapshot", hwnd, &[(b"own", own), (b"presented", rect),
        (b"parent", parent_rects.map_or(own, |(window, _)| window)),
        (b"parentclient", parent_rects.map_or(own, |(_, client)| client))]);
    Some(Snapshot { rect: wire_rect(rect)?,
        parent: record.parent.or(record.owner).map_or(0, |id| id.raw() as u64), title, visible: record.is_visible(), ready: record.presentation_ready,
        // A message-only window has no place on the display, nor has the
        // desktop's own window: the host desktop presents (`31fl§6`).
        displayed: !record.message_only && !record.desktop_root,
        extended: if record.parent.is_none() { state.window_extended_frame(window) } else { None },
        opacity: state.window_opacity(window),
        style: record.style, ex_style: record.ex_style, top_level: record.parent.is_none() })
}

fn update_snapshot(state: &WindowManager, hwnd: u64) -> Result<Option<Snapshot>, ()> {
    let id = window(hwnd).ok_or(())?;
    if !state.presentation_ready(id).ok_or(())? { return Ok(None); }
    snapshot(state, hwnd).map(Some).ok_or(())
}

/// A window is created hidden: WS_VISIBLE, which is the window's visibility,
/// stays out of the record until the creation show sets it.
fn create_snapshot(state: &mut WindowManager, hwnd: u64, style: u32, ex_style: u32) -> Option<Snapshot> {
    state.set_window_styles(window(hwnd)?, style & !ipc::win32_window::WS_VISIBLE, ex_style).ok()?;
    snapshot(state, hwnd)
}

fn reparent_payload(state:&WindowManager,hwnd:u64)->Option<Vec<u8>>{
    let parent=state.get(window(hwnd)?)?.parent.map_or(0,|id|id.raw() as u64);
    let mut payload=parent.to_le_bytes().to_vec();
    payload.extend_from_slice(&snapshot(state,hwnd)?.rect.encode_window().ok()?);Some(payload)
}

impl Snapshot {
    /// A top level's window-manager state on `monitors`; none for a child.
    /// # C: O(N_monitors)
    #[cfg_attr(not(target_os = "oxide-kernel"), allow(dead_code))]
    fn wm_state(&self, monitors: &[wire::Monitor]) -> Option<wire::wm_state::WmState> {
        self.top_level.then(|| wire::wm_state::decide(self.style, self.ex_style, self.rect, monitors))
    }
    fn create_payload(&self, style: u32, exstyle: u32) -> Option<Vec<u8>> {
        let mut payload = self.rect.encode_window().ok()?.to_vec();
        payload.extend_from_slice(&self.parent.to_le_bytes());
        payload.extend_from_slice(&style.to_le_bytes()); payload.extend_from_slice(&exstyle.to_le_bytes());
        Some(payload)
    }
}

/// What one display-side control came to: shown on a display, or accepted by
/// the null display driver of a desktop that has none
/// (`TransportError::null_driver`), which shows nothing and fails nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Shown { Displayed, NullDriver }

/// # C: O(1)
pub(super) fn shown(result: Result<(), crate::nt_compositor::TransportError>) -> Result<Shown, crate::nt_compositor::TransportError> {
    match result { Ok(()) => Ok(Shown::Displayed), Err(error) if error.null_driver() => Ok(Shown::NullDriver), Err(error) => Err(error) }
}

fn post(state: &mut WindowManager, id: WindowId, message: u32, wparam: u64, lparam: i64) -> bool {
    state.post_to_window(id, WinMessage { hwnd: Some(id), message, wparam, lparam }).is_ok()
}

/// Process ownership was checked before supplying this canonical manager.
/// Pointer mutation is delegated to that manager, never retained in the adapter.
/// # C: O(windows + text + queued messages)
/// Whether one compositor record is a key repeat: a press of a key already
/// held. Auto-repeat off drops exactly these and nothing else, so the first
/// press and every release still arrive.
/// # C: O(1)
pub(super) fn is_key_repeat(state: &WindowManager, record: &Record, layouts: Option<&Layouts>) -> bool {
    if record.header.opcode != Opcode::Key { return false; }
    let (Some(id), Some(key)) = (window(record.header.hwnd), key::decode(&record.payload)) else { return false; };
    key.pressed && key::stroke(state, id, &key, layouts).is_some_and(|stroke| state.key_is_down(stroke.vkey))
}

/// One pointer report the display made for a window: an absolute position
/// with the button state and wheel deltas, or a relative motion read while
/// the cursor is confined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PointerReport {
    Absolute { x: i32, y: i32, buttons: u32, wheel: i32, hwheel: i32 },
    Relative { delta: (i32, i32), raw: (i32, i32) },
}

impl PointerReport {
    /// Hand the report to the canonical cursor owner, answering the raw
    /// record it makes. # C: O(windows³ + queues)
    pub(super) fn apply(self, state: &mut WindowManager, id: WindowId) -> Result<Option<gui::rawinput::RawMouse>, gui::WindowError> {
        match self {
            Self::Absolute { x, y, buttons, wheel, hwheel } => state.post_compositor_pointer(id, x, y, buttons, wheel, hwheel),
            Self::Relative { delta, raw } => state.post_compositor_motion(id, delta, raw),
        }
    }
}

pub(super) fn apply_event(
    state: &mut WindowManager, keys: &mut SysKeyLatch, sent: &mut crate::nt_window::send::Queue, record: &Record,
    layouts: Option<&Layouts>, pointer: impl FnOnce(&mut WindowManager, WindowId, PointerReport) -> bool,
) -> bool {
    if record.validate().is_err() { return false; }
    let Some(id) = window(record.header.hwnd) else { return false; };
    if state.get(id).is_none() { return false; }
    let p = &record.payload;
    match record.header.opcode {
        Opcode::Configure => {
            let Ok(rect) = wire::Rect::decode_window(p) else { return false; };
            let next = WindowRect { left: rect.x, top: rect.y,
                right: rect.x + rect.width as i32, bottom: rect.y + rect.height as i32 };
            crate::nt_window::position::queue_compositor(state, sent, id, next)
        }
        // The display has lost pixels it cannot restore from what it retains.
        // The rectangle is stated in the window's own coordinates and becomes
        // an invalidation of that area, so the window repaints it through the
        // same update region an application-driven invalidation uses.
        Opcode::Damage => {
            let Ok(rect) = wire::Rect::decode(p) else { return false; };
            let exposed = WindowRect { left: rect.x, top: rect.y,
                right: rect.x + rect.width as i32, bottom: rect.y + rect.height as i32 };
            state.expose_compositor_window(id, exposed).is_ok()
        }
        // The source states the transition; the key it is, which message it
        // becomes, and the Alt context bit, are decided here against the
        // layout and key state this side keeps (`key`).
        Opcode::Key => key::decode(p).is_some_and(|record| key::apply(state, keys, id, &record, layouts)),
        Opcode::Pointer => {
            let x = wire::u32_at(p, 0).unwrap_or(0) as i32;
            let y = wire::u32_at(p, 4).unwrap_or(0) as i32;
            let buttons = wire::u32_at(p, 8).unwrap_or(u32::MAX);
            let wheel = wire::u32_at(p, 12).unwrap_or(0) as i32;
            let hwheel = wire::u32_at(p, 16).unwrap_or(0) as i32;
            if buttons & !POINTER_FLAGS != 0 || i16::try_from(wheel).is_err() || i16::try_from(hwheel).is_err() { return false; }
            pointer(state, id, PointerReport::Absolute { x, y, buttons, wheel, hwheel })
        }
        Opcode::Motion => {
            let word = |at| wire::u32_at(p, at).map(|value| value as i32);
            let (Ok(dx), Ok(dy), Ok(raw_dx), Ok(raw_dy)) = (word(0), word(4), word(8), word(12)) else { return false; };
            pointer(state, id, PointerReport::Relative { delta: (dx, dy), raw: (raw_dx, raw_dy) })
        }
        // The display's focus is a driver message the window's own thread
        // runs (`activation::display_focus_for_current`); a child has none.
        Opcode::Focus => {
            let Some(record) = state.get(id).filter(|record| record.style & ipc::win32_window::styles::WS_CHILD == 0) else { return false; };
            let focused = u64::from(wire::u32_at(p, 0) == Ok(1));
            sent.admit_unwaited(record.owner_tid, u64::from(id.raw()), crate::nt_window::internal_message::WM_WINE_DISPLAY_FOCUS, focused, 0)
        }
        Opcode::Close => post(state, id, gui::WM_CLOSE, 0, 0),
        _ => false,
    }
}

#[cfg(target_os = "oxide-kernel")]
mod live {
    use super::*;
    use alloc::sync::Arc;
    use sched::thread_group::ThreadGroup;
    use crate::nt_compositor::{self as transport, Completion, TransportError};
    const CONTROL_TIMEOUT_NS: u64 = 5_000_000_000;

    fn current_snapshot(hwnd: u64, style: u32, ex_style: u32) -> Result<(Arc<ThreadGroup>, Snapshot), TransportError> {
        let cur = sched::live::current().ok_or(TransportError::Disconnected)?;
        if !cur.is_nt_personality() { return Err(TransportError::Invalid); }
        let group = Arc::clone(&cur.thread_group);
        let value = {
            let mut entries = super::super::GUI.lock();
            let entry = entries.iter_mut().find(|e| e.group.ptr_eq(&Arc::downgrade(&group))).ok_or(TransportError::Unknown)?;
            let value = create_snapshot(&mut entry.windows.lock(), hwnd, style, ex_style).ok_or(TransportError::Unknown)?;
            value
        };
        Ok((group, value))
    }

    /// Every window control's one route to the display; the null display
    /// driver accepts it without a display (`shown`).
    fn publish(group: &Arc<ThreadGroup>, opcode: Opcode, hwnd: u64, payload: Vec<u8>) -> Result<(), TransportError> {
        shown(send(group, opcode, hwnd, payload)).map(|_| ())
    }

    fn send(group: &Arc<ThreadGroup>, opcode: Opcode, hwnd: u64, payload: Vec<u8>) -> Result<(), TransportError> {
        let ticket = transport::enqueue(group, opcode, hwnd, payload)?;
        match transport::wait_completion_current(ticket, CONTROL_TIMEOUT_NS)? {
            Completion::Presented => Ok(()),
            Completion::Failed(_) => Err(TransportError::Invalid),
            Completion::Pending => Err(TransportError::Timeout),
        }
    }

    fn set_ready(group: &Arc<ThreadGroup>, hwnd: u64, ready: bool) -> Result<(), TransportError> {
        let mut entries = super::super::GUI.lock();
        let entry = entries.iter_mut().find(|e| e.group.ptr_eq(&Arc::downgrade(group))).ok_or(TransportError::Unknown)?;
        let value = entry.windows.lock().set_presentation_ready(window(hwnd).ok_or(TransportError::Invalid)?, ready).map_err(|_| TransportError::Unknown);
        value
    }

    fn current_update(hwnd: u64) -> Result<Option<(Arc<ThreadGroup>, Snapshot)>, TransportError> {
        let cur = sched::live::current().ok_or(TransportError::Disconnected)?;
        if !cur.is_nt_personality() { return Err(TransportError::Invalid); }
        let group = Arc::clone(&cur.thread_group);
        let value = {
            let entries = super::super::GUI.lock();
            let entry = entries.iter().find(|e| e.group.ptr_eq(&Arc::downgrade(&group))).ok_or(TransportError::Unknown)?;
            let value = update_snapshot(&entry.windows.lock(), hwnd).map_err(|_| TransportError::Unknown)?;
            value
        };
        Ok(value.map(|value| (group, value)))
    }

    /// Invoke before WM_NCCREATE/WM_CREATE, outside GUI lock so callbacks can paint.
    /// Backend Create ACK precedes canonical readiness; rejection calls destruction.
    /// # C: O(windows + title) + bounded ACK wait; # Sleeps: yes
    pub(crate) fn publish_create_current(hwnd: u64, style: u32, exstyle: u32) -> Result<(), TransportError> {
        let (group, value) = current_snapshot(hwnd, style, exstyle)?;
        if value.ready || !value.displayed { return Ok(()); }
        // The null display driver creates the window and displays nothing: it
        // never becomes presentation-ready, so its later updates publish nothing.
        let payload = value.create_payload(style, exstyle).ok_or(TransportError::Invalid)?;
        if shown(send(&group, Opcode::Create, hwnd, payload))? == Shown::NullDriver { return Ok(()); }
        let result = set_ready(&group, hwnd, true)
            .and_then(|()| publish(&group, Opcode::Title, hwnd, value.title.clone()))
            .and_then(|()| publish_extended(&group, hwnd, value.extended))
            // A layered window's alpha reaches the display before it is shown.
            .and_then(|()| if value.opacity == wire::OPAQUE { Ok(()) } else { publish(&group, Opcode::Opacity, hwnd, value.opacity.to_le_bytes().to_vec()) })
            .and_then(|()| publish_wm_state(&group, hwnd, &value))
            .and_then(|()| publish(&group, Opcode::Visibility, hwnd, (value.visible as u32).to_le_bytes().to_vec()));
        if result.is_err() {
            let _ = set_ready(&group, hwnd, false);
            // A partially initialized XID is not a successful Windows creation.
            if publish(&group, Opcode::Destroy, hwnd, Vec::new()).is_err() { transport::disconnect(&group); }
        }
        result
    }

    /// Publish canonical tree parent after SetParent and GUI unlock. # C: O(windows) + ACK; # Sleeps: yes
    pub(crate) fn publish_reparent_current(hwnd:u64)->Result<(),TransportError>{
        let cur=sched::live::current().ok_or(TransportError::Disconnected)?;
        if !cur.is_nt_personality(){return Err(TransportError::Invalid);}
        let group=Arc::clone(&cur.thread_group);
        let payload={
            let entries=super::super::GUI.lock();
            let entry=entries.iter().find(|e|e.group.ptr_eq(&Arc::downgrade(&group))).ok_or(TransportError::Unknown)?;
            if !entry.windows.lock().presentation_ready(window(hwnd).ok_or(TransportError::Invalid)?).ok_or(TransportError::Unknown)?{return Ok(());}
            let value = reparent_payload(&entry.windows.lock(),hwnd).ok_or(TransportError::Invalid)?;
            value
        };
        publish(&group,Opcode::Reparent,hwnd,payload)
    }
    /// Invoke after canonical visibility mutation and GUI unlock. The first
    /// showing of a top level also hands the display its icons.
    /// # C: O(windows) + ACK, plus the icon publication; # Sleeps: yes
    pub(crate) fn publish_visibility_current(hwnd: u64) -> Result<(), TransportError> {
        let Some((group, value)) = current_update(hwnd)? else { return Ok(()); };
        publish(&group, Opcode::Visibility, hwnd, (value.visible as u32).to_le_bytes().to_vec())?;
        if value.visible { super::super::icon_display::shown_current(hwnd); }
        Ok(())
    }
    /// The window's icon images, already encoded by the icon owner.
    /// # C: O(windows + payload) + ACK; # Sleeps: yes
    pub(crate) fn publish_icon_current(hwnd: u64, payload: Vec<u8>) -> Result<(), TransportError> {
        let Some((group, _)) = current_update(hwnd)? else { return Ok(()); };
        publish(&group, Opcode::Icon, hwnd, payload)
    }
    /// A top level's extended-frame band, when it stored margins.
    fn publish_extended(group: &Arc<ThreadGroup>, hwnd: u64, extended: Option<wire::extended_frame::ExtendedFrame>) -> Result<(), TransportError> {
        extended.map_or(Ok(()), |band| publish(group, Opcode::ExtendedFrame, hwnd, band.encode()))
    }
    /// Invoke after the margins were stored and GUI unlock. # C: O(windows) + ACK; # Sleeps: yes
    pub(crate) fn publish_extended_frame_current(hwnd: u64) -> Result<(), TransportError> {
        let Some((group, value)) = current_update(hwnd)? else { return Ok(()); };
        publish_extended(&group, hwnd, value.extended)
    }
    /// A top level's window-manager state from its styles and extent on the
    /// desktop's monitors. # C: O(N_monitors) + ACK; # Sleeps: yes
    fn publish_wm_state(group: &Arc<ThreadGroup>, hwnd: u64, value: &Snapshot) -> Result<(), TransportError> {
        let monitors = crate::nt_compositor::monitors_current().unwrap_or_default();
        value.wm_state(&monitors).map_or(Ok(()), |state| publish(group, Opcode::WmState, hwnd, state.encode().to_vec()))
    }
    /// Invoke after the layered appearance or WS_EX_LAYERED changed and GUI
    /// unlock. # C: O(windows) + ACK; # Sleeps: yes
    pub(crate) fn publish_opacity_current(hwnd: u64) -> Result<(), TransportError> {
        let Some((group, value)) = current_update(hwnd)? else { return Ok(()); };
        publish(&group, Opcode::Opacity, hwnd, value.opacity.to_le_bytes().to_vec())
    }
    /// One client surface's placement or detachment (`31gb§2`); a window
    /// the display does not hold publishes nothing. # C: O(windows) + ACK; # Sleeps: yes
    pub(crate) fn publish_client_surface_current(hwnd: u64, surface: wire::client_surface::ClientSurface) -> Result<(), TransportError> {
        let Some((group, _)) = current_update(hwnd)? else { return Ok(()); };
        publish(&group, Opcode::ClientSurface, hwnd, surface.encode().map_err(|_| TransportError::Invalid)?)
    }
    /// Invoke after canonical text mutation and GUI unlock. # C: O(windows + title) + ACK; # Sleeps: yes
    pub(crate) fn publish_title_current(hwnd: u64) -> Result<(), TransportError> {
        let Some((group, value)) = current_update(hwnd)? else { return Ok(()); };
        publish(&group, Opcode::Title, hwnd, value.title)
    }
    /// Invoke only on application geometry mutations, never incoming Configure. # C: O(windows) + ACK; # Sleeps: yes
    pub(crate) fn publish_geometry_current(hwnd: u64) -> Result<(), TransportError> {
        let Some((group, value)) = current_update(hwnd)? else { return Ok(()); };
        publish(&group, Opcode::Geometry, hwnd, value.rect.encode_window().map_err(|_| TransportError::Invalid)?.to_vec())?;
        // A top level that now covers its monitor, or no longer does, tells the manager.
        publish_wm_state(&group, hwnd, &value)?;
        // The band's edges include the nonclient insets the new extent may change.
        publish_extended(&group, hwnd, value.extended)
    }
    /// Canonical positioning owns ordering; this only projects its admitted request.
    /// # C: O(windows) + ACK; # Sleeps: yes
    pub(crate) fn publish_position_current(hwnd: u64, insertion: Option<u64>, activate: bool) -> Result<(), TransportError> {
        let Some((group, _)) = current_update(hwnd)? else { return Ok(()); };
        let flags = if insertion.is_some() { wire::POSITION_ORDER } else { 0 }
            | if activate { wire::POSITION_ACTIVATE } else { 0 };
        let mut payload = insertion.unwrap_or(0).to_le_bytes().to_vec();
        payload.extend_from_slice(&flags.to_le_bytes()); payload.extend_from_slice(&0u32.to_le_bytes());
        publish(&group, Opcode::Position, hwnd, payload)
    }
    /// The display driver's clip: hold the pointer inside `rect` on `hwnd`'s
    /// surface and report device motion, or release it. Invoke after GUI
    /// unlock. # C: O(1) + ACK; # Sleeps: yes
    pub(crate) fn publish_clip_cursor_current(hwnd: u64, rect: Option<WindowRect>) -> Result<(), TransportError> {
        let cur = sched::live::current().ok_or(TransportError::Disconnected)?;
        if !cur.is_nt_personality() { return Err(TransportError::Invalid); }
        let clip = wire::ClipCursor { rect: rect.map(|rect| (rect.left, rect.top, rect.right, rect.bottom)) };
        publish(&cur.thread_group, Opcode::ClipCursor, hwnd, clip.encode())
    }
    /// Cleanup list is captured from canonical destruction order before removal.
    /// HWND may already be gone; caller must not use this as an unvalidated syscall.
    /// # C: O(bindings) + ACK; # Sleeps: yes
    pub(crate) fn publish_destroy_current(hwnd: u64) -> Result<(), TransportError> {
        if window(hwnd).is_none() { return Err(TransportError::Invalid); }
        let cur = sched::live::current().ok_or(TransportError::Disconnected)?;
        if !cur.is_nt_personality() { return Err(TransportError::Invalid); }
        let _ = set_ready(&cur.thread_group, hwnd, false);
        publish(&cur.thread_group, Opcode::Destroy, hwnd, Vec::new())
    }

    /// Register with transport before binding. The record arrived on
    /// `source`; it goes to the process holding its window when that
    /// connection serves the holder's desktop (`membership::event_target`).
    /// Wake executes after GUI unlock, including partial queue-full delivery.
    /// # C: O(processes + windows + payload); # Sleeps: no
    pub(crate) fn handle_event(source: &crate::nt_compositor::Source<'_>, record: &Record) -> bool {
        let holder = window(record.header.hwnd).and_then(|id| {
            let entries = super::super::GUI.lock();
            crate::nt_window::owner::window_owner_index(&entries, id).and_then(|index| entries[index].group.upgrade())
        });
        let Some(group) = crate::nt_compositor::membership::event_target(source.owner(), holder,
            |holder| source.serves(holder)) else { return false; };
        let group = &group;
        // Read before the GUI lock: the binding's lock is never taken under it.
        let layouts = if record.header.opcode == Opcode::Key { source.keyboard_layouts() } else { None };
        let (accepted, wait) = {
            let mut entries = super::super::GUI.lock();
            let Some(index) = entries.iter().position(|e| e.group.ptr_eq(&Arc::downgrade(group))) else { return false; };
            let entry = &mut entries[index];
            // A held key that repeats is a repeat only while the session wants
            // repeats; the first press and every release are never dropped.
            if is_key_repeat(&entry.windows.lock(), record, layouts.as_ref()) && !super::super::keyboard_auto_repeat() { return false; }
            let mut raw = None;
            let accepted = apply_event(&mut entry.windows.lock(), &mut entry.sys_key, &mut entry.sent, record, layouts.as_ref(), |state, id, report| {
                report.apply(state, id).map(|record| raw = record).is_ok()
            });
            let mut wait = alloc::vec![Arc::clone(&entry.wait)];
            // Keyboard and pointer traffic is what the idle timer measures;
            // configuration and damage from the display are not user input.
            if accepted && matches!(record.header.opcode, Opcode::Key | Opcode::Pointer | Opcode::Motion) { super::super::note_user_input(); }
            // Raw input is the desktop's: every process registered for it
            // takes the record, not only the one holding the window.
            if let Some(mouse) = raw { wait.extend(super::super::raw_dispatch::mouse(&mut entries, index, mouse)); }
            (accepted, wait)
        };
        // The display is short of pixels it asked for, not waiting on an
        // application that chose to draw: the coalescing window that batches an
        // application's own paints must not hold this window's repaint back.
        if accepted && matches!(record.header.opcode, Opcode::Damage | Opcode::Configure) {
            crate::nt_gdi::request_output_for_group(group);
        }
        for wait in wait { wait.wake_all(); }
        accepted
    }
}

#[cfg(target_os = "oxide-kernel")]
pub(crate) use live::{handle_event, publish_clip_cursor_current, publish_client_surface_current, publish_create_current, publish_destroy_current,
    publish_extended_frame_current, publish_geometry_current, publish_opacity_current, publish_icon_current, publish_reparent_current, publish_position_current, publish_title_current, publish_visibility_current};

#[cfg(test)]
#[path = "bridge/tests/events.rs"]
mod tests;
#[cfg(test)]
#[path = "bridge/tests/keys.rs"]
mod key_tests;
#[cfg(test)]
#[path = "bridge/tests/focus.rs"]
mod focus_tests;

#[cfg(test)]
#[path="bridge/tests/reparent.rs"]
mod reparent_tests;

#[cfg(test)]
#[path = "bridge/tests/null_driver.rs"]
mod null_driver_tests;

#[cfg(test)]
#[path = "bridge/tests/title.rs"]
mod title_tests;

#[cfg(test)]
#[path = "bridge/tests/extended_frame.rs"]
mod extended_frame_tests;
