//! Canonical HWND lifetime, geometry, painting and message work.
use super::*;
impl WindowManager {
    /// A window owner drawing handles from the window server's own block.
    /// Every window owner in one system must instead be given a block of its
    /// own, or two of them number different windows identically. # C: O(1)
    pub fn new() -> Self { Self::new_in_block(handle_space::SERVER_BLOCK) }

    /// A window owner drawing handles from one block of the system-wide
    /// handle space. A block beyond the space names nothing and is refused
    /// by falling back to no capacity at all. # C: O(1)
    pub fn new_in_block(block: u32) -> Self { Self { next: handle_space::block_first(block).unwrap_or(0), next_end: handle_space::block_end(block).unwrap_or(0), classes: Vec::new(), windows: Vec::new(), rects: Vec::new(), texts: Vec::new(), dirty: Vec::new(), painting: Vec::new(), queues: Vec::new(), timers: Vec::new(), focus: None, capture: None, cursor: (0, 0), buttons: 0, destroying: Vec::new(), keyboard: KeyboardState::default(), active: None, cursors: cursor_object::CursorIcons::new(), current_cursor: 0, cursor_count: 0, cursor_clip: None, cursor_change: 0, cursor_history: [cursor_pos::CursorPos { x: 0, y: 0, time: 0, info: 0 }; cursor_pos::CURSOR_HISTORY], cursor_latest: 0, menu_owner: None, move_size: None, hotkeys: hotkey::Hotkeys::new(), inputs: thread_input::ThreadInputs::new(), tracks: mouse_track::MouseTracks::new(), raw_input: rawinput::RawRegistrations::new(), layouts: Vec::new(), held_accents: Vec::new(), icons: window_icon::WindowIconTable::new(), attributes: Vec::new(), pointer_frame: 0, winprocs: winproc::WinProcs::new(), scroll_track: scroll::track::ScrollTracker::default() } }
    pub fn create(&mut self, owner_tid: u64, parent: Option<WindowId>, wndproc: u64) -> Result<WindowId, WindowError> {
        if parent.is_some_and(|parent| self.get(parent).is_none()) { return Err(WindowError::InvalidParent); }
        // A child shares its parent's DPI awareness from the start; a top-level
        // window's is the creating thread's, fixed by `set_creation_dpi_context`.
        let dpi_context = parent.and_then(|parent| self.get(parent)).map_or(0, |record| record.dpi_context);
        // A handle owner that has spent its block of the system-wide handle
        // space has no handle left to hand out: taking one from the next
        // block would name another owner's window.
        if self.next == 0 || self.next >= self.next_end { return Err(WindowError::NoMemory); }
        let id = WindowId(self.next);
        self.next += 1;
        self.windows.push((id, OwnedWindow::new(WindowRecord { owner_tid, parent, owner: None, wndproc, unicode: true, class_atom: None, sys_menu: None, id_menu: 0, presentation_ready: false, style: 0, ex_style: 0, client_rect: None, imc: None, fnid: 0, dlg_info: 0, mdi_client: false, message_only: false, desktop_root: false, nc_active: false, need_size: false, placement: WindowPlacement::new(), needs_show_owned_popup: false, dpi_context }, 0, 0).map_err(|_| WindowError::NoMemory)?));
        self.rects.push((id, WindowRect { left: 0, top: 0, right: 0, bottom: 0 }));
        self.texts.push((id, Vec::new()));
        if self.queues.iter().all(|(tid, _)| *tid != owner_tid) { self.queues.push((owner_tid, MessageQueue::default())); }
        Ok(id)
    }
    /// Every live window, in creation order. # C: O(N_windows)
    pub fn window_handles(&self) -> Vec<WindowId> { self.windows.iter().map(|(id, _)| *id).collect() }
    pub fn get(&self, id: WindowId) -> Option<WindowRecord> { self.windows.iter().find(|(window, _)| *window == id).map(|(_, entry)| entry.record) }
    /// Record the caption state the default WM_NCACTIVATE draws. # C: O(N_windows)
    pub fn set_nc_active(&mut self, id: WindowId, active: bool) -> Result<(), WindowError> {
        let Some((_, record)) = self.windows.iter_mut().find(|(window, _)| *window == id) else { return Err(WindowError::NoSuchWindow); };
        record.nc_active = active; Ok(())
    }
    /// Mark a window created under HWND_MESSAGE. # C: O(N_windows)
    pub fn set_message_only(&mut self, id: WindowId) -> Result<(), WindowError> {
        let Some((_, record)) = self.windows.iter_mut().find(|(window, _)| *window == id) else { return Err(WindowError::NoSuchWindow); };
        if record.parent.is_some() { return Err(WindowError::InvalidParent); }
        record.message_only = true; Ok(())
    }
    /// Mark the parentless window adopted as its desktop's own window. # C: O(N_windows)
    pub fn set_desktop_root(&mut self, id: WindowId) -> Result<(), WindowError> {
        let Some((_, record)) = self.windows.iter_mut().find(|(window, _)| *window == id) else { return Err(WindowError::NoSuchWindow); };
        if record.parent.is_some() || record.message_only { return Err(WindowError::InvalidParent); }
        record.desktop_root = true; Ok(())
    }
    /// Whether `hwnd` falls in this owner's block of the handle space; a
    /// handle another owner drew can never name one of these windows. # C: O(1)
    pub fn owns_handle(&self, hwnd: u32) -> bool {
        hwnd != 0 && self.next_end != 0 && handle_space::block_of(hwnd) == handle_space::block_of(self.next_end - 1)
    }
    /// The window and every ancestor carry WS_VISIBLE. # C: O(depth * N_windows)
    pub fn is_window_visible(&self, id: WindowId) -> bool {
        let mut cursor = Some(id);
        while let Some(current) = cursor {
            let Some(record) = self.get(current) else { return false; };
            if !record.is_visible() { return false; }
            cursor = record.parent;
        }
        true
    }

    /// Set or clear WS_VISIBLE alone, with none of the show work: the bare
    /// state edit fixtures and owner transactions build on. # C: O(N_windows)
    pub fn set_visible(&mut self, id: WindowId, visible: bool) -> Result<(), WindowError> {
        let (set, clear) = if visible { (WS_VISIBLE, 0) } else { (0, WS_VISIBLE) };
        self.set_style_bits(id, set, clear).map(|_| ())
    }
    /// Associate one canonical HMENU with a window and return the prior one.
    /// An effective child owns a control identifier in this slot, not a menu,
    /// so it is refused rather than silently overwritten. # C: O(N_windows)
    pub fn set_menu(&mut self, id: WindowId, menu: Option<u32>) -> Result<Option<u32>, WindowError> {
        let Some((_, record)) = self.windows.iter_mut().find(|(window, _)| *window == id) else { return Err(WindowError::NoSuchWindow); };
        if is_effective_child(record.style) { return Err(WindowError::InvalidParent); }
        let previous = menu_of(record.style, record.id_menu);
        record.id_menu = menu.map_or(0, u64::from);
        Ok(previous)
    }
    /// Detach a destroyed HMENU from every canonical HWND. A child's identifier
    /// that happens to equal the handle is not a menu and stays. # C: O(N_windows)
    pub fn clear_menu(&mut self, menu: u32) { for (_, record) in &mut self.windows { if menu_of(record.style, record.id_menu) == Some(menu) { record.id_menu = 0; } } }
    /// The menu named by the shared identifier slot, for a window whose style
    /// makes that slot a menu handle. # C: O(N_windows)
    pub fn menu(&self, id: WindowId) -> Option<u32> { let record = self.get(id)?; menu_of(record.style, record.id_menu) }
    /// Record the calling thread's focus window, answering the previous one.
    /// Queues nothing: the activation owner sends WM_KILLFOCUS/WM_SETFOCUS.
    /// # C: O(N_windows)
    pub fn set_focus(&mut self, tid: u64, id: Option<WindowId>) -> Result<Option<WindowId>, WindowError> {
        if let Some(id) = id {
            let record = self.get(id).ok_or(WindowError::NoSuchWindow)?;
            if record.owner_tid != tid { return Err(WindowError::WrongThread); }
        }
        Ok(core::mem::replace(&mut self.focus, id))
    }

    pub(super) fn queue_has_capacity(&self, tid: u64, additional: usize) -> bool {
        self.queues.iter().find(|(owner, _)| *owner == tid).is_some_and(|(_, queue)| queue.len().saturating_add(additional) <= MESSAGE_QUEUE_LIMIT)
    }
    /// Return the canonical focused window. # C: O(1)
    pub fn focused(&self) -> Option<WindowId> { self.focus }
    /// Set pointer capture and return the previous window.
    /// # C: O(N_windows + N_queues)
    pub fn set_capture(&mut self, tid: u64, id: WindowId) -> Result<Option<WindowId>, WindowError> {
        self.set_capture_window(tid, Some(id), 0)
    }
    /// Release pointer capture, answering whether one was held. Clearing the
    /// capture is admitted from any thread. # C: O(N_windows + N_queues)
    pub fn release_capture(&mut self, tid: u64) -> Result<bool, WindowError> {
        if self.capture.is_none() { return Ok(false); }
        self.set_capture_window(tid, None, 0).map(|previous| previous.is_some())
    }
    /// Return the live pointer-capture window. # C: O(1)
    pub const fn captured(&self) -> Option<WindowId> { self.capture }
    /// Read geometry from the canonical HWND record. # C: O(N_windows)
    pub fn rect(&self, id: WindowId) -> Option<WindowRect> { self.rects.iter().find(|(window, _)| *window == id).map(|(_, rect)| *rect) }
    /// Update geometry in the canonical HWND record. A move carries the client
    /// rectangle with it: the nonclient insets are unchanged by a move, and a
    /// client rectangle left at the old position names a different space than
    /// the window rectangle, against which a child's own client coordinates
    /// crop to nothing. A resize leaves the client rectangle to the nonclient
    /// size calculation that follows it. # C: O(N_windows)
    pub fn set_rect(&mut self, id: WindowId, rect: WindowRect) -> Result<(), WindowError> {
        let Some((_, current)) = self.rects.iter_mut().find(|(window, _)| *window == id) else { return Err(WindowError::NoSuchWindow); };
        let (dx, dy) = (rect.left.wrapping_sub(current.left), rect.top.wrapping_sub(current.top));
        *current = rect;
        if (dx, dy) == (0, 0) { return Ok(()); }
        let Some((_, record)) = self.windows.iter_mut().find(|(window, _)| *window == id) else { return Ok(()); };
        if let Some(client) = record.client_rect {
            record.client_rect = Some(WindowRect { left: client.left.wrapping_add(dx), top: client.top.wrapping_add(dy),
                right: client.right.wrapping_add(dx), bottom: client.bottom.wrapping_add(dy) });
        }
        Ok(())
    }
    /// Return the client rectangle in client coordinates. # C: O(N_windows)
    pub fn client_rect(&self, id: WindowId) -> Option<WindowRect> {
        let rect = self.get(id)?.client_rect.or_else(|| self.rect(id))?;
        Some(WindowRect { left: 0, top: 0, right: rect.right.checked_sub(rect.left)?, bottom: rect.bottom.checked_sub(rect.top)? })
    }
    /// The client rectangle in the same coordinates the window rectangle uses,
    /// before the origin normalisation `client_rect` applies. # C: O(N_windows)
    pub fn client_rect_raw(&self, id: WindowId) -> Option<WindowRect> {
        let record = self.get(id)?;
        record.client_rect.or_else(|| self.rect(id))
    }
    /// Adopt the client rectangle one nonclient size calculation produced.
    /// # C: O(N_windows)
    pub fn set_client_rect(&mut self, id: WindowId, rect: WindowRect) -> Result<(), WindowError> {
        let record = self.windows.iter_mut().find(|(window, _)| *window == id).ok_or(WindowError::NoSuchWindow)?;
        record.1.client_rect = Some(rect); Ok(())
    }
    /// Read the UTF-16 title/control text owned by one window. # C: O(N_windows)
    pub fn text(&self, id: WindowId) -> Option<&[u16]> { self.texts.iter().find(|(window, _)| *window == id).map(|(_, text)| text.as_slice()) }
    /// Replace the UTF-16 title/control text owned by one window. # C: O(N_windows + N_text)
    pub fn set_text(&mut self, id: WindowId, text: &[u16]) -> Result<(), WindowError> {
        let Some((_, current)) = self.texts.iter_mut().find(|(window, _)| *window == id) else { return Err(WindowError::NoSuchWindow); };
        current.clear(); current.extend_from_slice(text); Ok(())
    }
    pub(super) fn remove_window(&mut self, id: WindowId) -> Result<WindowRecord, WindowError> {
        let index = self.windows.iter().position(|(window, _)| *window == id).ok_or(WindowError::NoSuchWindow)?;
        let before = self.paint_obligations(id);
        for (_, queue) in &mut self.queues { queue.cleanup_window(id); }
        self.timers.retain(|timer| timer.hwnd != Some(id));
        self.rects.retain(|(window, _)| *window != id);
        self.texts.retain(|(window, _)| *window != id);
        self.dirty.retain(|(window, _)| *window != id);
        self.note_paint_change(id, before);
        self.icons.remove(id);
        self.forget_attributes(id);
        self.painting.retain(|(window, _)| *window != id);
        self.destroying.retain(|window| *window != id);
        if self.capture == Some(id) { self.capture = None; }
        if self.focus == Some(id) { self.focus = None; }
        if self.active == Some(id) { self.active = None; }
        Ok(self.windows.remove(index).1.record)
    }
    /// Destroy a window subtree, children before their parent, as required by
    /// the Win32 window lifetime contract. # C: O(N_windows²)
    pub fn destroy(&mut self, id: WindowId) -> Result<WindowRecord, WindowError> {
        let record = self.get(id).ok_or(WindowError::NoSuchWindow)?;
        // Hide before destroying children: the parent repaints what the window
        // covered, and descendants of a hidden window expose nothing.
        // A window whose area cannot be computed still hides and goes; it
        // only has nothing to expose.
        if record.is_visible() {
            let old = self.visible_snapshot(id).ok();
            if let Some((_, record)) = self.windows.iter_mut().find(|(window, _)| *window == id) { record.style &= !WS_VISIBLE; }
            if let Some(old) = old { let _ = self.expose_removed(id, &old); }
        }
        let children: Vec<WindowId> = self.windows.iter().filter_map(|(window, record)| (record.parent == Some(id)).then_some(*window)).collect();
        for child in children { let _ = self.destroy(child); }
        self.remove_window(id)
    }
    /// Reserve one live window for a synchronous destruction transaction. # C: O(N_windows)
    pub fn begin_destroy(&mut self, owner_tid: u64, id: WindowId) -> Result<bool, WindowError> {
        let record = self.get(id).ok_or(WindowError::NoSuchWindow)?;
        if record.owner_tid != owner_tid { return Err(WindowError::WrongThread); }
        let order = self.destruction_order(id).ok_or(WindowError::NoSuchWindow)?;
        if order.iter().any(|window| self.destroying.contains(window)) { return Ok(false); }
        self.destroying.extend(order); Ok(true)
    }
    /// Cancel a destruction reservation after callback setup fails. # C: O(N_windows)
    pub fn cancel_destroy(&mut self, id: WindowId) {
        let order = self.destruction_order(id).unwrap_or_default();
        self.destroying.retain(|window| !order.contains(window));
    }
    /// Return a stable preorder of a live window subtree for callback phases. # C: O(N_windows²)
    pub fn destruction_order(&self, id: WindowId) -> Option<Vec<WindowId>> {
        if self.get(id).is_none() { return None; }
        let mut order = Vec::new();
        self.append_destruction_order(id, &mut order);
        Some(order)
    }
    /// The live subtree with every window after its own children, the order
    /// destruction sends `WM_NCDESTROY` in. # C: O(N_windows²)
    pub fn destruction_post_order(&self, id: WindowId) -> Option<Vec<WindowId>> {
        if self.get(id).is_none() { return None; }
        let mut order = Vec::new();
        self.append_post_order(id, &mut order);
        Some(order)
    }
    fn append_post_order(&self, id: WindowId, order: &mut Vec<WindowId>) {
        let children: Vec<WindowId> = self.windows.iter().filter_map(|(window, record)| (record.parent == Some(id)).then_some(*window)).collect();
        for child in children { self.append_post_order(child, order); }
        order.push(id);
    }
    pub(super) fn append_destruction_order(&self, id: WindowId, order: &mut Vec<WindowId>) {
        order.push(id);
        let children: Vec<WindowId> = self.windows.iter().filter_map(|(window, record)| (record.parent == Some(id)).then_some(*window)).collect();
        for child in children { self.append_destruction_order(child, order); }
    }
    pub fn post_to_window(&mut self, id: WindowId, message: WinMessage) -> Result<(), WindowError> {
        self.post_to_window_with_bits(id, message, queue_status::QS_POSTED)
    }
    /// Enqueue one post stamped with the tick count it carries. # C: O(N_windows + N_queues)
    pub fn post_to_window_at(&mut self, id: WindowId, message: WinMessage, time: u32) -> Result<(), WindowError> {
        let pos = self.queue_pos_default();
        let owner = self.get(id).ok_or(WindowError::NoSuchWindow)?.owner_tid;
        let queue = self.queues.iter_mut().find(|(tid, _)| *tid == owner).map(|(_, queue)| queue)
            .ok_or(WindowError::NoSuchWindow)?;
        queue.post_with_bits_at(message, queue_status::QS_POSTED, time, pos).map_err(|_| WindowError::QueueFull)
    }
    /// Enqueue on the owning thread's queue with the wake bits the origin sets.
    /// # C: O(N_windows + N_queues)
    pub fn post_to_window_with_bits(&mut self, id: WindowId, message: WinMessage, bits: u32) -> Result<(), WindowError> {
        let pos = self.queue_pos_default();
        let owner = self.get(id).ok_or(WindowError::NoSuchWindow)?.owner_tid;
        let queue = self.queues.iter_mut().find(|(tid, _)| *tid == owner).map(|(_, queue)| queue)
            .ok_or(WindowError::NoSuchWindow)?;
        queue.post_with_bits(message, bits, pos).map_err(|_| WindowError::QueueFull)
    }
    /// Enqueue one hardware message, which counts as input rather than as a post. # C: O(N_windows)
    pub fn post_input_to_window(&mut self, id: WindowId, message: WinMessage) -> Result<(), WindowError> {
        let pos = self.queue_pos_default();
        let owner = self.get(id).ok_or(WindowError::NoSuchWindow)?.owner_tid;
        let queue = self.queues.iter_mut().find(|(tid, _)| *tid == owner).map(|(_, queue)| queue)
            .ok_or(WindowError::NoSuchWindow)?;
        queue.post_input(message, pos).map_err(|_| WindowError::QueueFull)
    }
    /// Enqueue one native keyboard transition on the focused window's owner queue. # C: O(N_windows)
    pub fn post_key(&mut self, tid: u64, key: u16, pressed: bool, repeat: bool) -> Result<(), WindowError> {
        let window = self.focus.ok_or(WindowError::NoFocus)?;
        let record = self.get(window).ok_or(WindowError::NoSuchWindow)?;
        if record.owner_tid != tid { return Err(WindowError::WrongThread); }
        self.post_input_to_window(window, WinMessage { hwnd: Some(window), message: if pressed { WM_KEYDOWN } else { WM_KEYUP }, wparam: key as u64, lparam: key_lparam(pressed, repeat) })
    }
    /// Enqueue one hardware key transition on the focused window. # C: O(N_windows)
    pub fn post_focused_key(&mut self, key: u16, pressed: bool, repeat: bool) -> Result<(), WindowError> {
        let window = self.focus.ok_or(WindowError::NoFocus)?;
        self.post_input_to_window(window, WinMessage { hwnd: Some(window), message: if pressed { WM_KEYDOWN } else { WM_KEYUP }, wparam: key as u64, lparam: key_lparam(pressed, repeat) })
    }
    /// Enqueue one relative mouse transition on the focused window. # C: O(N_windows)
    pub fn post_focused_mouse(&mut self, code: u16, delta: i32) -> Result<(), WindowError> {
        let window = self.focus.ok_or(WindowError::NoFocus)?;
        let rect = self.client_rect(window).ok_or(WindowError::NoSuchWindow)?;
        if code != 0 && code != 1 { return Ok(()); }
        let axis = if code == 0 { &mut self.cursor.0 } else { &mut self.cursor.1 };
        *axis = axis.saturating_add(delta);
        let limit = if code == 0 { rect.right } else { rect.bottom };
        if limit > 0 { *axis = (*axis).clamp(0, limit - 1); }
        self.post_input_to_window(window, WinMessage { hwnd: Some(window), message: WM_MOUSEMOVE, wparam: 0, lparam: mouse_lparam(self.cursor.0, self.cursor.1) })
    }
    /// Convert one accepted Linux pointer event into a capture-aware message.
    /// The cursor stays inside the clip rectangle; the raw record reports the
    /// device's own motion. Answers that record. # C: O(N_windows)
    pub fn post_hardware_mouse(&mut self, ev_type: u16, code: u16, value: i32) -> Result<Option<rawinput::RawMouse>, WindowError> {
        let mut transition = rawinput::MouseTransition::default();
        if ev_type == EV_REL && (code == REL_X || code == REL_Y) {
            let mut point = self.cursor;
            if code == REL_X { point.0 = point.0.saturating_add(value); transition.dx = value; }
            else { point.1 = point.1.saturating_add(value); transition.dy = value; }
            let point = self.clipped_point(point);
            if point != self.cursor { self.cursor = point; self.post_pointer(WM_MOUSEMOVE)?; }
            return Ok(transition.raw());
        }
        if ev_type == EV_REL && code == REL_WHEEL {
            let delta = value.saturating_mul(120).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            transition.wheel = delta;
            self.post_pointer_with(WM_MOUSEWHEEL, self.buttons as u32 | ((delta as u16 as u32) << 16))?;
            return Ok(transition.raw());
        }
        if ev_type != EV_KEY { return Ok(None); }
        let (message, bit, button) = match code {
            BTN_LEFT => (if value != 0 { WM_LBUTTONDOWN } else { WM_LBUTTONUP }, MK_LBUTTON, rawinput::RawButton::Left),
            BTN_RIGHT => (if value != 0 { WM_RBUTTONDOWN } else { WM_RBUTTONUP }, MK_RBUTTON, rawinput::RawButton::Right),
            BTN_MIDDLE => (if value != 0 { WM_MBUTTONDOWN } else { WM_MBUTTONUP }, MK_MBUTTON, rawinput::RawButton::Middle),
            _ => return Ok(None),
        };
        if value != 0 { self.buttons |= bit; } else { self.buttons &= !bit; }
        transition.press(button, value != 0);
        self.post_pointer_with(message, self.buttons as u32)?;
        Ok(transition.raw())
    }
    pub(super) fn post_pointer(&mut self, message: u32) -> Result<(), WindowError> { self.post_pointer_with(message, self.buttons as u32) }
    pub(super) fn post_pointer_with(&mut self, message: u32, wparam: u32) -> Result<(), WindowError> {
        let window = self.capture.or_else(|| self.windows.iter().rev().find_map(|(id, record)| {
            if !record.is_visible() { return None; }
            let rect = self.rect(*id)?;
            (self.cursor.0 >= rect.left && self.cursor.0 < rect.right && self.cursor.1 >= rect.top && self.cursor.1 < rect.bottom).then_some(*id)
        }));
        let Some(window) = window else { return Err(WindowError::NoFocus); };
        // A process that asked for raw input with no legacy messages takes
        // the state change but not the message.
        if self.raw_input.mouse_no_legacy() { return Ok(()); }
        // Raw input is queued in screen coordinates: the hit test that decides
        // whether the point is over the client area or the frame runs at
        // retrieval, and it is what translates the ones that are.
        self.post_input_to_window(window, WinMessage { hwnd: Some(window), message, wparam: wparam as u64, lparam: mouse_lparam(self.cursor.0, self.cursor.1) })
    }
    /// # C: O(N_queued * N_windows² + N_windows³)
    pub fn peek_for_thread(&mut self, tid: u64, filter: MessageFilter, remove: bool) -> Option<WinMessage> {
        self.peek_for_thread_kind(tid, filter, remove, true, queue_status::QS_ALLINPUT)
    }
    /// Posted/quit/paint fallback after hardware processing. # C: O(N_queued * N_windows² + N_windows³)
    pub fn peek_posted_for_thread(&mut self, tid: u64, filter: MessageFilter, remove: bool) -> Option<WinMessage> {
        self.peek_for_thread_kind(tid, filter, remove, false, queue_status::QS_ALLINPUT)
    }
    /// Class-filtered posted/quit/paint/timer retrieval after hardware processing. # C: O(N_queued * N_windows² + N_windows³)
    pub fn peek_posted_with_flags(&mut self,tid:u64,filter:MessageFilter,flags:u32)->Option<WinMessage>{
        self.peek_for_thread_kind(tid,filter,flags&queue_status::PM_REMOVE!=0,false,queue_status::retrieval_classes(flags))
    }
    fn peek_for_thread_kind(&mut self, tid: u64, filter: MessageFilter, remove: bool, hardware: bool, classes:u32) -> Option<WinMessage> {
        self.retarget_keyboard(tid);
        let now = self.queue_pos_default();
        let queue_index = self.queues.iter().position(|(owner, _)| *owner == tid)?;
        let windows = &self.windows;
        let matches = |message| message_matches_in_windows(windows, filter, message);
        let queue = &mut self.queues[queue_index].1;
        if let Some(message) = queue.peek_matching(matches, remove, hardware, classes&!queue_status::QS_TIMER).or_else(|| if classes&queue_status::QS_POSTMESSAGE!=0{queue.quit_message(filter, remove, now)}else{None}) {
            self.note_retrieved_message(tid, message, timekeeper::monotonic_ns());
            return Some(message);
        }
        // A deferred paint is synthesised by the retrieval, so it carries the
        // tick count of the retrieval rather than a queued stamp.
        let pos = self.queue_pos_default();
        let message=if classes&queue_status::QS_PAINT!=0{self.take_pending_paint(tid,filter,remove)}else{None};
        let Some(message)=message else{
            let windows=&self.windows;
            let message=self.queues[queue_index].1.peek_matching(|message|message_matches_in_windows(windows,filter,message),remove,hardware,classes&queue_status::QS_TIMER)?;
            self.note_retrieved_message(tid,message,timekeeper::monotonic_ns());return Some(message);
        };
        self.note_thread_message_time(tid, msg_time::tick_ms());
        self.note_thread_message_pos(tid, pos);
        Some(message)
    }
    /// # C: O(1)
    pub fn window_count(&self) -> usize { self.windows.len() }
    /// Validate the optional HWND filter before a queue lookup. # C: O(N_windows)
    pub fn validate_message_filter(&self, window: Option<WindowId>) -> Result<(), WindowError> {
        if window.is_some_and(|window| self.get(window).is_none()) { return Err(WindowError::NoSuchWindow); }
        Ok(())
    }
    /// Store one window's system-menu bar and report the one it replaced.
    /// # C: O(N_windows)
    pub fn set_sys_menu(&mut self, id: WindowId, menu: Option<u32>) -> Result<Option<u32>, WindowError> {
        let (_, record) = self.windows.iter_mut().find(|(window, _)| *window == id).ok_or(WindowError::NoSuchWindow)?;
        let previous = record.sys_menu;
        record.sys_menu = menu;
        Ok(previous)
    }
    /// # C: O(N_windows)
    pub fn sys_menu(&self, id: WindowId) -> Option<u32> { self.get(id).and_then(|record| record.sys_menu) }

    /// Post one message on a named thread's queue; a thread without a queue
    /// takes no message. # C: O(N_queues)
    pub fn post_to_thread(&mut self, tid: u64, message: WinMessage) -> Result<(), WindowError> {
        let pos = self.queue_pos_default();
        let queue = self.queues.iter_mut().find(|(owner, _)| *owner == tid).map(|(_, queue)| queue)
            .ok_or(WindowError::NoSuchWindow)?;
        queue.post(message, pos).map_err(|_| WindowError::QueueFull)
    }
    pub fn post_quit(&mut self, tid: u64, code: i32) {
        if let Some((_, queue)) = self.queues.iter_mut().find(|(owner, _)| *owner == tid) { queue.post_quit(code); }
        else { let mut queue = MessageQueue::default(); queue.post_quit(code); self.queues.push((tid, queue)); }
    }
    /// # C: O(N_queued * N_windows² + N_windows³)
    pub fn take_for_thread(&mut self, tid: u64, filter: MessageFilter) -> QueueResult {
        self.take_for_thread_kind(tid, filter, true)
    }
    /// Posted/quit/paint fallback after hardware processing. # C: O(N_queued * N_windows² + N_windows³)
    pub fn take_posted_for_thread(&mut self, tid: u64, filter: MessageFilter) -> QueueResult {
        self.take_for_thread_kind(tid, filter, false)
    }
    fn take_for_thread_kind(&mut self, tid: u64, filter: MessageFilter, hardware: bool) -> QueueResult {
        match self.peek_for_thread_kind(tid,filter,true,hardware,queue_status::QS_ALLINPUT){
            Some(message) if message.message==WM_QUIT=>QueueResult::Quit(message.wparam as i32),
            Some(message)=>QueueResult::Message(message),None=>QueueResult::Empty,
        }
    }

    pub fn quit_pending(&self, tid: u64) -> bool { self.queues.iter().find(|(owner, _)| *owner == tid).is_some_and(|(_, queue)| queue.quit_pending()) }
    pub fn len(&self) -> usize { self.windows.len() }

}

#[cfg(test)]
#[path = "tests/desktop_owner.rs"]
mod desktop_owner_tests;
