//! One server event read from the X connection, translated to the bridge
//! event it becomes, or consumed here when it becomes none.
use super::*;

impl Backend {
    pub(super) fn translate(&mut self, raw: *mut ffi::GenericEvent) -> Option<BridgeEvent> {
        // SAFETY: every event xcb returns holds at least its 32-byte head.
        if unsafe { *(raw as *const u8) } & 0x7f == ffi::GENERIC_EVENT {
            let event = self.translate_generic(raw);
            // SAFETY: the event was allocated by xcb for this caller and is not used after this free.
            unsafe { libc::free(raw as *mut libc::c_void); }
            return event;
        }
        let bytes = unsafe { std::slice::from_raw_parts(raw as *const u8, 32) };
        let synthetic = bytes[0] & 0x80 != 0;
        let sequence = unsafe { (*raw).full_sequence };
        // Exposures of one window arrive as a series; `count` is how many follow.
        let expose_count = u16::from_ne_bytes([bytes[16], bytes[17]]);
        self.trace_server_event(bytes);
        self.note_map_state(bytes);
        let event = if bytes[0] & 0x7f == ffi::CLIENT_MESSAGE {
            let type_atom = u32::from_ne_bytes(bytes[8..12].try_into().ok()?);
            let protocol = u32::from_ne_bytes(bytes[12..16].try_into().ok()?);
            if type_atom == self.atoms.wm_protocols && protocol == self.atoms.wm_delete { decode_event(bytes) } else { None }
        } else { decode_event(bytes) };
        unsafe { libc::free(raw as *mut libc::c_void); }
        match event {
            // The display asks for pixels it no longer holds. The surface this
            // backend retains for the window is the same pixels the
            // application last drew, so an exposure it can serve from that
            // copy is served here and costs the application nothing. Only what
            // the copy cannot answer - a window that has never presented, or
            // one whose surface no longer describes its extent - travels on as
            // damage the window itself must repaint.
            Some(BridgeEvent::Damage { hwnd: xid, rect }) => { let hwnd = self.xid_to_hwnd.get(&xid).copied()?; self.expose(hwnd, rect, expose_count == 0) }
            Some(BridgeEvent::Close { hwnd: xid }) => self.xid_to_hwnd.get(&xid).copied().map(|hwnd| BridgeEvent::Close { hwnd }),
            Some(BridgeEvent::Configure { hwnd: xid, rect }) => {
                let hwnd = self.xid_to_hwnd.get(&xid).copied()?;
                let window = self.windows.get_mut(&hwnd)?;
                if window.configure_sequence.is_some_and(|expected| crate::extent::obsolete_configure(sequence, expected)) { return None; }
                window.configure_sequence = None;
                if crate::extent::is_empty_backing((window.width, window.height), (rect.right - rect.left, rect.bottom - rect.top)) { return None; }
                let xid = window.xid;
                // The server has just stated the window's real extent. The
                // canonical owner sizes its next frame from the same
                // notification, so a stale extent here refuses that frame and
                // every one after it: the window keeps its last pixels for the
                // rest of its life. The retained surface follows the extent,
                // keeping the pixels both extents share.
                let reported = (u32::try_from(rect.right - rect.left).unwrap_or(0), u32::try_from(rect.bottom - rect.top).unwrap_or(0));
                if let Some(extent) = crate::extent::notified((window.width, window.height), reported) {
                    super::retention::set_extent(window, extent.0, extent.1);
                    window.rect = Rect { left: window.rect.left, top: window.rect.top,
                        right: window.rect.left + extent.0 as i32, bottom: window.rect.top + extent.1 as i32 };
                }
                // A child's ConfigureNotify states its position inside its
                // parent's X window, which is the parent's window rectangle;
                // the canonical owner takes the parent's client origin back
                // off it. Translating it to the screen instead would offset
                // the child by wherever its top level happens to sit.
                let toplevel = window.parent == self.root;
                // A real ConfigureNotify reports a position in the parent's
                // coordinates. A window manager that decorates a top-level
                // window reparents it into a frame, so that position is an
                // offset inside the frame and not where the window is; only
                // the synthetic notification a window manager sends is
                // already root-relative.
                let rect = if synthetic || !toplevel { rect } else { self.root_position(xid).map_or(rect, |(left, top)| Rect { left, top, right: left + (rect.right - rect.left), bottom: top + (rect.bottom - rect.top) }) };
                self.windows.get_mut(&hwnd)?.rect=rect;
                Some(BridgeEvent::Configure { hwnd, rect })
            }
            Some(BridgeEvent::Input(input)) => {
                let input = self.retarget_input(input)?;
                if let InputEvent::Focus { hwnd, focused } = input { self.note_frame_active(hwnd, focused); }
                self.map_input(input)
            }
            Some(BridgeEvent::WorkArea(_)) => self.snapshot_event(),
            other => other,
        }
    }
}
