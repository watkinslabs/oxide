use std::collections::{BTreeMap, VecDeque};
use std::ffi::CString;
use std::ptr;

use crate::ffi;
use crate::geometry::{MonitorSnapshot, Rect};
use crate::protocol::{validate_title, BridgeCommand, BridgeEvent, Frame, InputEvent, NativeTransport, TransportError};

pub type Xid = u32;
#[path = "caret/x11.rs"]
mod caret;
#[path = "visibility.rs"]
mod visibility;
#[path = "x11/activation.rs"]
mod activation;
#[path = "x11/decode.rs"]
mod decode;
#[path = "x11/translate.rs"]
mod translate;
#[path = "x11/expose.rs"]
mod expose;
#[path = "x11/position.rs"]
pub(crate) mod position;
#[path = "x11/reparent.rs"]
mod reparent;
#[path = "x11/map_paint.rs"]
mod map_paint;
#[path = "x11/readback.rs"]
mod readback;
#[path = "x11/retention.rs"]
mod retention;
#[path = "x11/requests.rs"]
pub(crate) mod requests;
#[path = "x11/title.rs"]
mod title;
#[path = "x11/icon.rs"]
mod icon;
#[path = "x11/wm_state.rs"]
mod wm_state;
#[path = "x11/frame_material.rs"]
mod frame_material;
#[path = "x11/trace.rs"]
mod trace;
#[path = "x11/keyboard.rs"]
mod keyboard;
#[path = "x11/client_surface.rs"]
mod client_surface;
#[path = "x11/clip.rs"]
mod clip;
#[path = "x11/managed_switch.rs"]
mod managed_switch;
pub use decode::decode_event;

#[derive(Debug)]
pub enum BackendError { DisplayUnavailable, X11, InvalidCommand, Transport(TransportError), Wait(std::io::Error) }

struct Window { xid: Xid, parent: Xid, gc: ffi::Gcontext, rect: Rect, width: u32, height: u32, requested_visible: bool, configure_sequence: Option<u32>, surface: Option<crate::retained::Retained>, caret: crate::caret::Surface,
    /// An activation asked for while the window was not yet mapped; the
    /// window manager ignores activation of an unmapped window.
    activation_pending: bool,
    /// The window-manager state last applied (`x11/wm_state.rs`).
    wm_state: Option<syscall::nt_compositor::wm_state::WmState>,
    /// The server reported the window mapped (MapNotify) and not since unmapped.
    viewable: bool,
    /// Bounds of the held exposures of the series in progress (top level only).
    exposed: Option<Rect>,
    /// The kernel committed a paint burst into the surface at this extent:
    /// what it holds is the whole window.
    committed: bool,
    /// The window manager maps this window (it is not override-redirect).
    managed: bool,
    /// The window's background is its surface, set for a map in flight.
    map_background: bool,
    /// The band composed over frame material (`frame_material`).
    extended: syscall::nt_compositor::extended_frame::ExtendedFrame,
    /// The window holds the desktop's focus, which picks its frame material.
    active: bool }

pub struct Backend { readback: readback::State, conn: *mut ffi::Connection, keymap: *mut ffi::XkbKeymap, state: *mut ffi::XkbState, context: *mut ffi::XkbContext, max_request_bytes: usize, root: Xid, visual: ffi::Visualid, depth: u8, screen: Rect, atoms: Atoms, windows: BTreeMap<u32, Window>, xid_to_hwnd: BTreeMap<Xid, u32>,
    /// Client surfaces this backend placed, by XID, with their window and the
    /// rectangle they cover in it (`client_surface`).
    client_surfaces: BTreeMap<Xid, (u32, Rect)>, down_keys: BTreeMap<u8, bool>, extra_buttons: u32, pending: VecDeque<BridgeEvent>,
    /// The display's keymap record, described once (`keyboard`).
    layouts: Option<syscall::nt_compositor::keymap::Keymap>,
    /// The input extension once a clip first needs it, and the confinement
    /// in force (`clip`).
    raw: Option<clip::RawInput>, clip: Option<clip::Clip> }

#[derive(Clone, Copy)] struct Atoms { wm_protocols: ffi::Atom, wm_delete: ffi::Atom, wm_transient_for: ffi::Atom, net_wm_name: ffi::Atom, utf8_string: ffi::Atom, net_workarea: ffi::Atom, net_current_desktop: ffi::Atom, net_active_window: ffi::Atom, net_wm_state: ffi::Atom, net_wm_state_above: ffi::Atom, net_wm_user_time: ffi::Atom, net_wm_icon: ffi::Atom, net_wm_window_opacity: ffi::Atom, motif_wm_hints: ffi::Atom, net_wm_state_fullscreen: ffi::Atom, net_wm_state_maximized_vert: ffi::Atom, net_wm_state_maximized_horz: ffi::Atom }

impl Drop for Backend { fn drop(&mut self) { if !self.state.is_null() { unsafe { ffi::xkb_state_unref(self.state); } } if !self.keymap.is_null() { unsafe { ffi::xkb_keymap_unref(self.keymap); } } if !self.context.is_null() { unsafe { ffi::xkb_context_unref(self.context); } } if !self.conn.is_null() { unsafe { ffi::xcb_disconnect(self.conn); } } } }

impl Backend {
    pub fn xid_for(&self, hwnd: u32) -> Option<Xid> { self.windows.get(&hwnd).map(|window| window.xid) }
    #[cfg(test)]
    pub(crate) fn parent_xid_for(&self, hwnd: u32) -> Option<Xid> { self.windows.get(&hwnd).map(|window| window.parent) }
    #[cfg(test)]
    pub(crate) fn transient_xid_for(&self, hwnd: u32) -> Option<Xid> {
        let xid = self.windows.get(&hwnd)?.xid;
        self.property_u32s_typed(xid, self.atoms.wm_transient_for, ffi::ATOM_WINDOW)?.first().copied()
    }
    #[cfg(test)]
    pub(crate) fn window_layout_for_test(&self, hwnd: u32) -> Option<(bool, u32, u32)> { self.windows.get(&hwnd).map(|window| (window.requested_visible, window.width, window.height)) }
    #[cfg(test)]
    pub(crate) fn map_input_for_test(&mut self, input: InputEvent) -> Option<BridgeEvent> { self.map_input(input) }
    #[cfg(test)]
    pub(crate) fn retained_for_test(&self, hwnd: u32) -> Option<(Vec<u32>, Vec<Rect>)> { self.windows.get(&hwnd)?.surface.as_ref().map(|s| (s.pixels_for_test(), s.held_for_test())) }
    #[cfg(test)]
    pub(crate) fn pending_event_for_test(&mut self) -> Option<BridgeEvent> { self.pending.pop_front() }
    /// The X connection's socket, so a caller can block on it instead of
    /// asking for events that have not arrived. Events already decoded and
    /// queued inside the library do not make it readable, so a caller drains
    /// `poll_event` to empty before waiting on it.
    ///
    /// # C: O(1)
    pub fn connection_fd(&self) -> std::os::fd::RawFd { unsafe { ffi::xcb_get_file_descriptor(self.conn) } }
    /// Whether the connection can still carry requests. A broken one never
    /// produces another event, so a wait on its descriptor would never end.
    ///
    /// # C: O(1)
    pub fn connected(&self) -> bool { unsafe { ffi::xcb_connection_has_error(self.conn) == 0 } }
    /// Pushes queued requests to the server. A caller that blocks without
    /// doing this waits for a reply to a request still sitting in the
    /// library's output buffer.
    ///
    /// # C: O(1) amortised
    pub fn flush(&self) { unsafe { ffi::xcb_flush(self.conn); } }
    /// Name the connect stage that is taking the time. Startup is a series of
    /// synchronous X round trips and the bridge handshake is bounded, so when
    /// it does not finish, which round trip is outstanding is the diagnosis.
    fn stage(start: std::time::Instant, name: &str) {
        eprintln!("windows-compositor: connect stage {name} at {}ms", start.elapsed().as_millis());
    }

    pub fn connect(display: Option<&str>) -> Result<Self, BackendError> {
        let started = std::time::Instant::now();
        Self::stage(started, "begin");
        let display = display.map(CString::new).transpose().map_err(|_| BackendError::DisplayUnavailable)?;
        let mut screen_no = 0;
        let conn = unsafe { ffi::xcb_connect(display.as_ref().map_or(ptr::null(), |v| v.as_ptr()), &mut screen_no) };
        if conn.is_null() || unsafe { ffi::xcb_connection_has_error(conn) } != 0 { if !conn.is_null() { unsafe { ffi::xcb_disconnect(conn); } } return Err(BackendError::DisplayUnavailable); }
        Self::stage(started, "xcb-connected");
        let setup = unsafe { ffi::xcb_get_setup(conn) };
        let mut it = unsafe { ffi::xcb_setup_roots_iterator(setup) };
        for _ in 0..screen_no { unsafe { ffi::xcb_screen_next(&mut it); } }
        if it.data.is_null() { unsafe { ffi::xcb_disconnect(conn); } return Err(BackendError::X11); }
        let screen = unsafe { &*it.data };
        let atoms = Atoms {
            wm_protocols: intern(conn, "WM_PROTOCOLS")?, wm_delete: intern(conn, "WM_DELETE_WINDOW")?, wm_transient_for: intern(conn, "WM_TRANSIENT_FOR")?,
            net_wm_name: intern(conn, "_NET_WM_NAME")?, utf8_string: intern(conn, "UTF8_STRING")?,
            net_workarea: intern(conn, "_NET_WORKAREA")?, net_current_desktop: intern(conn, "_NET_CURRENT_DESKTOP")?,
            net_active_window: intern(conn, "_NET_ACTIVE_WINDOW")?, net_wm_state: intern(conn, "_NET_WM_STATE")?, net_wm_state_above: intern(conn, "_NET_WM_STATE_ABOVE")?, net_wm_user_time: intern(conn, "_NET_WM_USER_TIME")?, net_wm_icon: intern(conn, "_NET_WM_ICON")?,
            net_wm_window_opacity: intern(conn, "_NET_WM_WINDOW_OPACITY")?,
            motif_wm_hints: intern(conn, "_MOTIF_WM_HINTS")?, net_wm_state_fullscreen: intern(conn, "_NET_WM_STATE_FULLSCREEN")?,
            net_wm_state_maximized_vert: intern(conn, "_NET_WM_STATE_MAXIMIZED_VERT")?, net_wm_state_maximized_horz: intern(conn, "_NET_WM_STATE_MAXIMIZED_HORZ")?,
        };
        Self::stage(started, "atoms-interned");
        let root = screen.root;
        let screen_rect = Rect { left: 0, top: 0, right: screen.width_in_pixels as i32, bottom: screen.height_in_pixels as i32 };
        let root_events = [ffi::EVENT_PROPERTY_CHANGE];
        unsafe { ffi::xcb_change_window_attributes(conn, root, ffi::CW_EVENT_MASK, root_events.as_ptr()); ffi::xcb_flush(conn); }
        let context = unsafe { ffi::xkb_context_new(0) }; if context.is_null() { unsafe { ffi::xcb_disconnect(conn); } return Err(BackendError::X11); }
        let mut major = 0; let mut minor = 0; let mut base_event = 0; let mut base_error = 0;
        if unsafe { ffi::xkb_x11_setup_xkb_extension(conn, 1, 0, 0, &mut major, &mut minor, &mut base_event, &mut base_error) } == 0 { unsafe { ffi::xkb_context_unref(context); ffi::xcb_disconnect(conn); } return Err(BackendError::X11); }
        Self::stage(started, "xkb-extension");
        if !keyboard::detectable_auto_repeat(conn) { eprintln!("windows-compositor: display refused detectable auto-repeat"); }
        let device = unsafe { ffi::xkb_x11_get_core_keyboard_device_id(conn) }; if device < 0 { unsafe { ffi::xkb_context_unref(context); ffi::xcb_disconnect(conn); } return Err(BackendError::X11); }
        let keymap = unsafe { ffi::xkb_x11_keymap_new_from_device(context, conn, device, 0) }; if keymap.is_null() { unsafe { ffi::xkb_context_unref(context); ffi::xcb_disconnect(conn); } return Err(BackendError::X11); }
        let state = unsafe { ffi::xkb_x11_state_new_from_device(keymap, conn, device) };
        if state.is_null() { unsafe { ffi::xkb_keymap_unref(keymap); ffi::xkb_context_unref(context); ffi::xcb_disconnect(conn); } return Err(BackendError::X11); }
        Self::stage(started, "keymap-ready");
        let max_request_bytes = (unsafe { ffi::xcb_get_maximum_request_length(conn) } as usize).saturating_mul(4).min(64 * 1024);
        Ok(Self { readback: readback::State::default(), conn, keymap, state, context, max_request_bytes, root, visual: screen.root_visual, depth: screen.root_depth, screen: screen_rect, atoms, windows: BTreeMap::new(), xid_to_hwnd: BTreeMap::new(), client_surfaces: BTreeMap::new(), down_keys: BTreeMap::new(), extra_buttons: 0, pending: VecDeque::new(), layouts: None, raw: None, clip: None }.with_keymap())
    }

    /// Queue the keymap record, the first thing the kernel hears after the
    /// monitors: every key record is read against it. # C: O(keymap description)
    fn with_keymap(mut self) -> Self {
        if let Some(event) = self.keymap_event() { self.pending.push_back(event); }
        self
    }

    /// `_NET_CURRENT_DESKTOP` and `_NET_WORKAREA` are published by a window
    /// manager and are optional. GNOME's XWayland server exposes neither, so
    /// requiring them made the bridge unusable on the very desktop it targets.
    /// With no published work area the whole screen is the work area, which is
    /// the answer X itself always has. Only a screen with no geometry at all
    /// is a real absence.
    pub fn monitor_snapshot(&self) -> Option<MonitorSnapshot> {
        if self.screen.right <= self.screen.left || self.screen.bottom <= self.screen.top { return None; }
        let desktop = self.property_u32(self.root, self.atoms.net_current_desktop).unwrap_or(0);
        let work_area = match self.property_u32s(self.root, self.atoms.net_workarea) {
            // A published work area must decode. A window manager emitting a
            // malformed one is a real fault and is not papered over.
            Some(values) => crate::geometry::decode_work_area(&values, desktop)?,
            // Publishing none is normal, and a later property change replaces
            // this with the real one the moment a window manager sets it.
            None => self.screen,
        };
        Some(MonitorSnapshot { desktop, monitor: self.screen, work_area })
    }
    #[cfg(test)]
    pub(crate) fn seed_test_ewmh(&self) { let desktop = [0u32]; let area = [0u32, 0, 320, 220]; unsafe { ffi::xcb_change_property(self.conn, ffi::PROP_MODE_REPLACE, self.root, self.atoms.net_current_desktop, ffi::ATOM_CARDINAL, 32, 1, desktop.as_ptr() as *const _); ffi::xcb_change_property(self.conn, ffi::PROP_MODE_REPLACE, self.root, self.atoms.net_workarea, ffi::ATOM_CARDINAL, 32, 4, area.as_ptr() as *const _); ffi::xcb_flush(self.conn); } }
    pub fn handle_command(&mut self, command: BridgeCommand) -> Result<Vec<BridgeEvent>, BackendError> {
        match command {
            BridgeCommand::Create { hwnd, title, rect, parent, style, ex_style } => { validate_title(&title).map_err(BackendError::Transport)?; self.create(hwnd, &title, rect, parent, style, ex_style)?; Ok(self.snapshot_event().into_iter().collect()) }
            BridgeCommand::Reparent { hwnd, parent, rect } => { self.reparent(hwnd,parent,rect)?; Ok(Vec::new()) }
            BridgeCommand::Show { hwnd } => { self.show(hwnd)?; Ok(Vec::new()) }
            BridgeCommand::Hide { hwnd } => { let window = self.windows.get_mut(&hwnd).ok_or(BackendError::InvalidCommand)?; window.requested_visible = false; trace::request(hwnd, window.xid, "unmap", format_args!("")); unsafe { ffi::xcb_unmap_window(self.conn, window.xid); ffi::xcb_flush(self.conn); } Ok(Vec::new()) }
            BridgeCommand::SetTitle { hwnd, title } => { validate_title(&title).map_err(BackendError::Transport)?; let xid = self.windows.get(&hwnd).ok_or(BackendError::InvalidCommand)?.xid; self.publish_title(xid, &title); Ok(Vec::new()) }
            BridgeCommand::SetIcon { hwnd, images } => { let xid = self.windows.get(&hwnd).ok_or(BackendError::InvalidCommand)?.xid; self.publish_icon(xid, &images); Ok(Vec::new()) }
            BridgeCommand::SetWmState { hwnd, state } => { self.set_wm_state(hwnd, state)?; Ok(Vec::new()) }
            BridgeCommand::SetOpacity { hwnd, opacity } => { let xid = self.windows.get(&hwnd).ok_or(BackendError::InvalidCommand)?.xid; self.publish_opacity(xid, opacity); Ok(Vec::new()) }
            BridgeCommand::Configure { hwnd, rect } => { let window = self.windows.get_mut(&hwnd).ok_or(BackendError::InvalidCommand)?; let width = u32::try_from(rect.right - rect.left).map_err(|_| BackendError::InvalidCommand)?; let height = u32::try_from(rect.bottom - rect.top).map_err(|_| BackendError::InvalidCommand)?; retention::set_extent(window, width, height); let (x_width, x_height) = crate::extent::backing((width, height)); let values = [rect.left as u32, rect.top as u32, x_width, x_height]; trace::request(hwnd, window.xid, "configure", format_args!("rect={rect:?} visible={}", window.requested_visible)); unsafe { window.configure_sequence = Some(ffi::xcb_configure_window(self.conn, window.xid, ffi::CONFIGURE_X | ffi::CONFIGURE_Y | ffi::CONFIGURE_WIDTH | ffi::CONFIGURE_HEIGHT, values.as_ptr()).sequence); if width == 0 || height == 0 || !window.requested_visible { ffi::xcb_unmap_window(self.conn, window.xid); } ffi::xcb_flush(self.conn); } window.rect = rect; let map = window.requested_visible && self.mappable(hwnd); if map { self.map_now(hwnd)?; } Ok(Vec::new()) }
            BridgeCommand::Frame { hwnd, frame } => { self.present(hwnd, &frame)?; Ok(Vec::new()) }
            BridgeCommand::Position { hwnd, insertion, activate } => { self.position(hwnd, insertion, activate)?; Ok(Vec::new()) }
            BridgeCommand::Caret { hwnd, snapshot } => { self.update_caret(hwnd, snapshot)?; Ok(Vec::new()) }
            BridgeCommand::Commit { hwnd } => { self.commit(hwnd)?; Ok(Vec::new()) }
            BridgeCommand::ExtendedFrame { hwnd, band } => { self.set_extended_frame(hwnd, band)?; Ok(Vec::new()) }
            BridgeCommand::Destroy { hwnd } => { if self.clip_window() == Some(hwnd) { self.release_clip(); } self.destroy(hwnd)?; Ok(Vec::new()) }
            BridgeCommand::ClipCursor { hwnd, rect } => { self.clip_cursor(hwnd, rect)?; Ok(Vec::new()) }
            BridgeCommand::ClientSurface { hwnd, surface } => { self.client_surface(hwnd, surface)?; Ok(Vec::new()) }
        }
    }

    /// The next bridge event, or `None` once the server's queue is empty. An
    /// X event this backend consumes without a bridge event does not end the
    /// drain: the events behind it are already read from the socket, and the
    /// descriptor will not signal them again.
    pub fn poll_event(&mut self) -> Option<BridgeEvent> {
        loop {
            if let Some(event) = self.pending.pop_front() { return Some(event); }
            let raw = unsafe { ffi::xcb_poll_for_event(self.conn) };
            if raw.is_null() { return None; }
            if let Some(event) = self.translate(raw) { return Some(event); }
        }
    }

    pub fn run_once<T: NativeTransport>(&mut self, transport: &mut T) -> Result<bool, BackendError> {
        if let Some(event) = self.poll_event() { self.send_event(transport, event)?; return Ok(true); }
        let Some(inbound) = transport.recv().map_err(BackendError::Transport)? else { return Ok(false); };
        let result = self.handle_command(inbound.command);
        match result {
            Ok(events) => { for event in events { self.send_event(transport, event)?; } self.send_event(transport, BridgeEvent::Ack { sequence: inbound.sequence, hwnd: inbound.hwnd, status: 0 })?; }
            Err(error) => { eprintln!("windows-compositor: refused sequence={} hwnd={:#x} error={error:?}", inbound.sequence, inbound.hwnd); self.send_event(transport, BridgeEvent::Ack { sequence: inbound.sequence, hwnd: inbound.hwnd, status: 1 })?; }
        }
        Ok(true)
    }

    fn send_event<T: NativeTransport>(&self, transport: &mut T, event: BridgeEvent) -> Result<(), BackendError> {
        if crate::trace_events() && !matches!(event, BridgeEvent::Ack { .. }) {
            eprintln!("windows-compositor: event {event:?}");
        }
        transport.send(event).map_err(BackendError::Transport)
    }

    fn create(&mut self, hwnd: u32, title: &[u16], rect: Rect, parent: u64, style: u32, ex_style: u32) -> Result<(), BackendError> {
        use crate::styles::{WS_CHILD, WS_POPUP, WS_VISIBLE};
        let width = u32::try_from(rect.right - rect.left).map_err(|_| BackendError::InvalidCommand)?; let height = u32::try_from(rect.bottom - rect.top).map_err(|_| BackendError::InvalidCommand)?;
        if self.windows.contains_key(&hwnd) || width > u16::MAX as u32 || height > u16::MAX as u32 { return Err(BackendError::InvalidCommand); }
        // WS_POPUP takes precedence when both bits are present.  Such a
        // window is an owned top-level surface, not an X child; the owner is
        // represented by WM_TRANSIENT_FOR below.
        let is_child = style & (WS_CHILD | WS_POPUP) == WS_CHILD;
        let (x_parent, x, y) = if is_child { let parent_hwnd = u32::try_from(parent).map_err(|_| BackendError::InvalidCommand)?; let parent_window = self.windows.get(&parent_hwnd).ok_or(BackendError::InvalidCommand)?; (parent_window.xid, rect.left, rect.top) } else { (self.root, rect.left, rect.top) };
        let xid = unsafe { ffi::xcb_generate_id(self.conn) }; let gc = unsafe { ffi::xcb_generate_id(self.conn) };
        // A window the window manager does not manage is override-redirect: no
        // frame, no placement of the manager's choosing, no focus taken from
        // whoever holds it. A dropdown menu is exactly that window, and the
        // attribute is settled before the window is mapped because a manager
        // reads it when the map request arrives. The value list is ordered by
        // its mask bit, override-redirect before the event mask.
        let override_redirect = u32::from(!crate::managed::at_creation(style, ex_style));
        let events = ffi::EVENT_KEY_PRESS | ffi::EVENT_KEY_RELEASE | ffi::EVENT_BUTTON_PRESS | ffi::EVENT_BUTTON_RELEASE | ffi::EVENT_POINTER_MOTION | ffi::EVENT_EXPOSURE | ffi::EVENT_STRUCTURE_NOTIFY | ffi::EVENT_FOCUS_CHANGE;
        // A top level is the window's whole surface: a black background pixel
        // and north-west bit gravity keep a resize's surviving pixels in place
        // and fill only what the window has not yet drawn. A child shows its
        // parent's pixels (background None) until it draws.
        let (mask, values): (u32, Vec<u32>) = if is_child { (ffi::CW_OVERRIDE_REDIRECT | ffi::CW_EVENT_MASK, vec![override_redirect, events]) }
            else { (ffi::CW_BACK_PIXEL | ffi::CW_BORDER_PIXEL | ffi::CW_BIT_GRAVITY | ffi::CW_BACKING_STORE | ffi::CW_OVERRIDE_REDIRECT | ffi::CW_EVENT_MASK,
                vec![map_paint::PLAIN_BACKGROUND, 0, ffi::GRAVITY_NORTH_WEST, ffi::BACKING_STORE_NOT_USEFUL, override_redirect, events]) };
        let (x_width, x_height) = crate::extent::backing((width, height));
        let configure_sequence;
        unsafe { configure_sequence = Some(ffi::xcb_create_window(self.conn, self.depth, xid, x_parent, x as i16, y as i16, x_width as u16, x_height as u16, 0, ffi::WINDOW_CLASS_INPUT_OUTPUT, self.visual, mask, values.as_ptr()).sequence); ffi::xcb_create_gc(self.conn, gc, xid, ffi::GC_SUBWINDOW_MODE, &ffi::INCLUDE_INFERIORS); }
        self.publish_title(xid, title);
        unsafe { ffi::xcb_change_property(self.conn, ffi::PROP_MODE_REPLACE, xid, self.atoms.wm_protocols, ffi::ATOM_ATOM, 32, 1, &self.atoms.wm_delete as *const _ as *const _); ffi::xcb_flush(self.conn); }
        // The owner travels in the parent field for a window that is not an X
        // child, whatever its style: an owned window names its owner here, not
        // only a popup.
        if !is_child && parent != 0 { let owner = self.windows.get(&u32::try_from(parent).map_err(|_| BackendError::InvalidCommand)?).ok_or(BackendError::InvalidCommand)?.xid; unsafe { ffi::xcb_change_property(self.conn, ffi::PROP_MODE_REPLACE, xid, self.atoms.wm_transient_for, ffi::ATOM_WINDOW, 32, 1, &owner as *const _ as *const _); ffi::xcb_flush(self.conn); } }
        if width == 0 || height == 0 { unsafe { ffi::xcb_unmap_window(self.conn, xid); } }
        let requested_visible = style & WS_VISIBLE != 0;
        // A top level has presented nothing yet: its first frame maps it.
        if crate::first_frame::may_map(!is_child, requested_visible, width, height, false) { unsafe { ffi::xcb_map_window(self.conn, xid); } }
        trace::request(hwnd, xid, "create", format_args!("parent={x_parent:#x} owner={parent:#x} override={override_redirect} rect={rect:?} visible={requested_visible}"));
        self.windows.insert(hwnd, Window { xid, parent: x_parent, gc, rect, width, height, requested_visible, configure_sequence, surface: None, caret: crate::caret::Surface::default(), activation_pending: false, wm_state: None, viewable: false, exposed: None, committed: false, managed: override_redirect == 0, map_background: false, extended: Default::default(), active: false }); self.xid_to_hwnd.insert(xid, hwnd); Ok(())
    }

    /// Apply one frame's sub-rectangle to the surface this backend retains for
    /// the window, then put that sub-rectangle on the display.
    fn present(&mut self, hwnd: u32, frame: &Frame) -> Result<(), BackendError> {
        {
            let Some(window) = self.windows.get_mut(&hwnd) else {
                eprintln!("windows-compositor: frame-refused hwnd={hwnd:#x} step=window frame={}x{} damage={:?}", frame.width, frame.height, frame.damage);
                return Err(BackendError::InvalidCommand);
            };
            if window.width != frame.width || window.height != frame.height {
                let (width, height) = (window.width, window.height);
                eprintln!("windows-compositor: frame-clipped hwnd={hwnd:#x} frame={}x{} window={width}x{height} damage={:?}", frame.width, frame.height, frame.damage);
                // The window changed extent after this frame was captured;
                // the overlap is presented and the next frame carries the rest.
                return match crate::extent::fit(frame, width, height) { Some(fitted) => self.present(hwnd, &fitted), None => Ok(()) };
            }
        }
        let was_mappable = self.mappable(hwnd);
        self.retain_frame(hwnd,frame)?;
        // The frame that completes the picture maps the window, which replays
        // everything retained for it; any other frame goes straight on.
        if !was_mappable && self.mappable(hwnd) { self.map_now(hwnd)?; } else {
            self.repaint_mode(hwnd, frame.damage, ffi::INCLUDE_INFERIORS).inspect_err(|error| {
                eprintln!("windows-compositor: frame-refused hwnd={hwnd:#x} step=repaint frame={}x{} damage={:?} held={} error={error:?}", frame.width, frame.height, frame.damage,
                    self.windows.get(&hwnd).and_then(|w| w.surface.as_ref()).is_some_and(|s| s.holds(frame.damage)));
            })?;
        }
        self.observe_frame(hwnd, frame.damage);
        Ok(())
    }

    fn repaint(&self, hwnd: u32, damage: Rect) -> Result<(), BackendError> {
        self.repaint_mode(hwnd,damage,ffi::CLIP_BY_CHILDREN)
    }

    fn repaint_mode(&self, hwnd: u32, damage: Rect, mode:u32) -> Result<(), BackendError> {
        let mut cookies = Vec::new();
        self.submit_retained(hwnd, damage, mode, &mut cookies)?;
        requests::finish(self.conn, hwnd, cookies)
    }

    /// Queue the requests that put one held part of a window's retained
    /// surface on the display; the caller completes the batch. # C: O(damage pixels)
    fn submit_retained(&self, hwnd: u32, damage: Rect, mode: u32, cookies: &mut Vec<ffi::VoidCookie>) -> Result<(), BackendError> {
        let window = self.windows.get(&hwnd).ok_or(BackendError::InvalidCommand)?;
        let surface = window.surface.as_ref().ok_or(BackendError::InvalidCommand)?;
        if surface.width != window.width || surface.height != window.height { return Err(BackendError::InvalidCommand); }
        if !damage.is_inside(surface.width, surface.height) { return Err(BackendError::InvalidCommand); }
        // A surface holds only what has been presented into it. Its storage
        // covers the window from the moment it is allocated, and reading a
        // never-presented part of it back onto the display puts the colour of
        // empty storage over pixels the window owns and this backend has
        // never seen. Those pixels are the window's to state, so an exposure
        // reaching past what the surface holds belongs to the window.
        if !surface.holds(damage) { return Err(BackendError::InvalidCommand); }
        // Restore one drawable without overwriting independently retained
        // descendants. New drawing explicitly includes its child coverage.
        // SAFETY: the live window GC and mode value survive this checked request.
        cookies.push(unsafe { ffi::xcb_change_gc_checked(self.conn,window.gc,ffi::GC_SUBWINDOW_MODE,&mode) });
        self.put_surface(window, surface, window.xid, damage, cookies)
    }

    /// Queue the image requests writing `damage` of a surface into `target`,
    /// the window or a drawable of its depth. # C: O(damage pixels)
    fn put_surface(&self, window: &Window, surface: &crate::retained::Retained, target: Xid, damage: Rect, cookies: &mut Vec<ffi::VoidCookie>) -> Result<(), BackendError> {
        // The overlay is applied while the damaged pixels are assembled, so
        // the retained surface keeps what the application drew and no second
        // copy of the window exists to hold a composite.
        let overlay = window.caret.covered();
        // A band composes the top level's whole tree, children included.
        let placement = self.band_placement(window);
        let damage_width = (damage.right - damage.left) as usize;
        let payload_limit = self.max_request_bytes.saturating_sub(32).max(4);
        let tile_width = damage_width.min(payload_limit / 4).max(1);
        let tile_height = (payload_limit / tile_width.saturating_mul(4)).max(1);
        for y in (damage.top as usize..damage.bottom as usize).step_by(tile_height) { for x in (damage.left as usize..damage.right as usize).step_by(tile_width) {
            let w = tile_width.min(damage.right as usize - x); let h = tile_height.min(damage.bottom as usize - y); let mut damaged = Vec::with_capacity(w.saturating_mul(h).saturating_mul(4));
            for row in y..y + h {
                let line = surface.run(row, x, w).ok_or(BackendError::InvalidCommand)?;
                let touched = overlay.is_some_and(|o| (row as i32) >= o.top && (row as i32) < o.bottom && (x as i32) < o.right && ((x + w) as i32) > o.left);
                let shown = |index: usize, pixel: u32| placement.map_or(pixel, |m| m.shown((x + index) as i64, row as i64, pixel));
                if touched { for (index, pixel) in line.iter().enumerate() { damaged.extend_from_slice(&(shown(index, *pixel) ^ window.caret.xor_at((x + index) as i32, row as i32)).to_le_bytes()); } }
                else { for (index, pixel) in line.iter().enumerate() { damaged.extend_from_slice(&shown(index, *pixel).to_le_bytes()); } }
            }
            // Submit every tile before checking the batch, retaining each error cookie.
            // SAFETY: connection, window and graphics context are live for the backend, and the tile buffer covers data_len bytes.
            cookies.push(unsafe { ffi::xcb_put_image_checked(self.conn, ffi::IMAGE_FORMAT_Z_PIXMAP, target, window.gc, w as u16, h as u16, x as i16, y as i16, 0, self.depth, damaged.len() as u32, damaged.as_ptr()) });
        }
        }
        Ok(())
    }

    /// Every window this backend holds below one X window, deepest first. The
    /// server destroys a window's whole subtree with it, so these records
    /// describe windows that no longer exist the moment their root is gone.
    /// # C: O(N_windows^2)
    fn subtree(&self, root: Xid) -> Vec<u32> {
        let mut generation = vec![root];
        let mut found = Vec::new();
        // The window tree is finite and acyclic; the bound answers rather than
        // spinning if a parent link is ever wrong.
        for _ in 0..self.windows.len() {
            let next: Vec<(u32, Xid)> = self.windows.iter().filter(|(_, window)| generation.contains(&window.parent)).map(|(hwnd, window)| (*hwnd, window.xid)).collect();
            if next.is_empty() { break; }
            generation = next.iter().map(|(_, xid)| *xid).collect();
            found.extend(next.into_iter().map(|(hwnd, _)| hwnd));
        }
        found.reverse();
        found
    }

    /// Destroy one window. One request destroys its descendants in the server
    /// too, so their records go with it: a record left behind names a window
    /// that no longer exists, refuses every frame for the rest of its life,
    /// and refuses the next creation that draws the same handle.
    /// # C: O(N_windows^2)
    fn destroy(&mut self, hwnd: u32) -> Result<(), BackendError> {
        let window = self.windows.remove(&hwnd).ok_or(BackendError::InvalidCommand)?;
        self.xid_to_hwnd.remove(&window.xid);
        let mut gone = vec![hwnd];
        for descendant in self.subtree(window.xid) {
            if let Some(removed) = self.windows.remove(&descendant) { self.xid_to_hwnd.remove(&removed.xid); gone.push(descendant); }
        }
        self.park_client_surfaces(&gone);
        trace::request(hwnd, window.xid, "destroy", format_args!(""));
        unsafe { ffi::xcb_destroy_window(self.conn, window.xid); ffi::xcb_flush(self.conn); }
        Ok(())
    }
    fn snapshot_event(&self) -> Option<BridgeEvent> { self.monitor_snapshot().map(BridgeEvent::WorkArea) }
    fn property_u32(&self, window: Xid, atom: ffi::Atom) -> Option<u32> { let values = self.property_u32s(window, atom)?; crate::geometry::decode_cardinals(&values) }
    fn property_u32s(&self, window: Xid, atom: ffi::Atom) -> Option<Vec<u32>> { self.property_u32s_typed(window, atom, ffi::ATOM_CARDINAL) }
    fn property_u32s_typed(&self, window: Xid, atom: ffi::Atom, type_: ffi::Atom) -> Option<Vec<u32>> { let cookie = unsafe { ffi::xcb_get_property(self.conn, 0, window, atom, type_, 0, 4) }; let mut error = ptr::null_mut(); let reply = unsafe { ffi::xcb_get_property_reply(self.conn, cookie, &mut error) }; if reply.is_null() { return None; } if unsafe { (*reply).format } != 32 { unsafe { libc::free(reply as *mut _); } return None; } let len = unsafe { ffi::xcb_get_property_value_length(reply) }; if len < 0 || len % 4 != 0 { unsafe { libc::free(reply as *mut _); } return None; } let ptr = unsafe { ffi::xcb_get_property_value(reply) as *const u32 }; let values = unsafe { std::slice::from_raw_parts(ptr, len as usize / 4) }.to_vec(); unsafe { libc::free(reply as *mut _); } Some(values) }
    /// Where a top-level window sits on the screen, which is not what a real
    /// ConfigureNotify reports once a window manager has reparented it.
    fn root_position(&self, xid: Xid) -> Option<(i32, i32)> {
        let cookie = unsafe { ffi::xcb_translate_coordinates(self.conn, xid, self.root, 0, 0) };
        let mut error = ptr::null_mut();
        let reply = unsafe { ffi::xcb_translate_coordinates_reply(self.conn, cookie, &mut error) };
        if reply.is_null() { return None; }
        let position = unsafe { ((*reply).dst_x as i32, (*reply).dst_y as i32) };
        // SAFETY: xcb hands the reply to the caller to release exactly once.
        unsafe { libc::free(reply as *mut _); }
        Some(position)
    }
    /// X events name an X window; every layer above this one names an HWND.
    /// An event on a window this bridge does not own is not a window event at
    /// all and is dropped, which is the same answer the translation gives for
    /// a window destroyed between the server's dispatch and this poll.
    fn retarget_input(&self, input: InputEvent) -> Option<InputEvent> {
        let xid = match input { InputEvent::Key { hwnd, .. } | InputEvent::Scan { hwnd, .. } | InputEvent::Button { hwnd, .. } | InputEvent::Motion { hwnd, .. } | InputEvent::Pointer { hwnd, .. } | InputEvent::Focus { hwnd, .. } => hwnd };
        let hwnd = self.xid_to_hwnd.get(&xid).copied()?;
        Some(match input {
            InputEvent::Key { press, keycode, state, .. } => InputEvent::Key { hwnd, press, keycode, state },
            InputEvent::Scan { press, scan, modifiers, locks, .. } => InputEvent::Scan { hwnd, press, scan, modifiers, locks },
            InputEvent::Button { press, button, x, y, state, .. } => InputEvent::Button { hwnd, press, button, x, y, state },
            InputEvent::Motion { x, y, state, .. } => InputEvent::Motion { hwnd, x, y, state },
            InputEvent::Pointer { x, y, buttons, wheel, hwheel, .. } => InputEvent::Pointer { hwnd, x, y, buttons, wheel, hwheel },
            InputEvent::Focus { focused, .. } => InputEvent::Focus { hwnd, focused },
        })
    }
    fn map_input(&mut self, input: InputEvent) -> Option<BridgeEvent> {
        if let InputEvent::Key { hwnd, press, keycode, .. } = input { self.map_key(hwnd, press, keycode) }
 else { self.map_pointer(input) }
    }

    /// X reports the modifier state in effect before the event's own
    /// transition and names buttons by number; a window message carries a
    /// complete Win32 button mask and a wheel axis. X publishes no state bit
    /// for the fourth and fifth buttons, so their mask is carried here.
    fn map_pointer(&mut self, input: InputEvent) -> Option<BridgeEvent> {
        let (hwnd, x, y, state, transition) = match input {
            // A confined pointer does not move where core motion reports it;
            // its motion arrives as raw device motion instead (`clip`).
            InputEvent::Motion { .. } if self.clip_window().is_some() => return None,
            InputEvent::Motion { hwnd, x, y, state } => (hwnd, x, y, state, None),
            InputEvent::Button { hwnd, press, button, x, y, state } => (hwnd, x, y, state, Some((press, button))),
            other => return Some(BridgeEvent::Input(other)),
        };
        const TRACKED: u32 = crate::pointer::MK_XBUTTON1 | crate::pointer::MK_XBUTTON2;
        let mut wheel = 0; let mut hwheel = 0; let mut transitioned = 0; let mut released = 0;
        if let Some((press, button)) = transition {
            match (crate::pointer::button_mask(button), crate::pointer::wheel_for(button)) {
                // The state X reports predates this event's own transition, so
                // a press is not yet held there and a release still is.
                (Some(mask), _) => { if press { transitioned = mask; } else { released = mask; }
                    if mask & TRACKED != 0 { if press { self.extra_buttons |= mask; } else { self.extra_buttons &= !mask; } } }
                // A wheel is a button press in X, and its release stands for
                // no motion at all rather than for a second notch.
                (None, Some((delta, horizontal))) => { if !press { return None; } if horizontal { hwheel = delta; } else { wheel = delta; } }
                (None, None) => return None,
            }
        }
        let buttons = ((crate::pointer::buttons_from_state(state) | (self.extra_buttons & TRACKED)) | transitioned) & !released;
        Some(BridgeEvent::Input(InputEvent::Pointer { hwnd, x, y, buttons, wheel, hwheel }))
    }
}

fn intern(conn: *mut ffi::Connection, name: &str) -> Result<ffi::Atom, BackendError> { let name = CString::new(name).map_err(|_| BackendError::X11)?; let cookie = unsafe { ffi::xcb_intern_atom(conn, 0, name.as_bytes().len() as u16, name.as_ptr()) }; let mut error = ptr::null_mut(); let reply = unsafe { ffi::xcb_intern_atom_reply(conn, cookie, &mut error) }; if reply.is_null() { return Err(BackendError::X11); } let atom = unsafe { (*reply).atom }; unsafe { libc::free(reply as *mut _); } Ok(atom) }

