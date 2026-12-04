//! The cursor clip a window holds: the pointer is grabbed and confined to an
//! input-only window covering the clip rectangle, and the motion the device
//! makes is read from the input extension's raw events, because a confined
//! pointer no longer moves where the core events can see it.
use super::*;
use crate::raw_motion::{decode_raw_motion, relative_pointers, MotionAccumulator, GENERIC_EVENT_HEADER};

/// The input extension version this client announces: raw events reach a
/// client that announces 2.1 or later even while it holds a grab.
const XI_MAJOR: u16 = 2;
const XI_MINOR: u16 = 2;
/// Pointer events the grab reports to the grabbing client.
const GRAB_EVENTS: u16 = (ffi::EVENT_BUTTON_PRESS | ffi::EVENT_BUTTON_RELEASE | ffi::EVENT_POINTER_MOTION) as u16;

/// One confinement in force.
pub(crate) struct Clip { hwnd: u32, window: Xid }

/// The input extension as this connection uses it.
pub(crate) struct RawInput { opcode: u8, relative: Vec<u16>, motion: MotionAccumulator }

impl Backend {
    /// Announce the extension version and select raw motion on the root,
    /// once; a server without the extension confines with no raw motion.
    /// # C: O(devices) round trips: 2
    fn raw_input(&mut self) -> Option<&mut RawInput> {
        if self.raw.is_none() {
            // SAFETY: xcb_get_extension_data reads the library's cached reply for the input extension id; the pointer stays owned by the connection.
            let data = unsafe { ffi::xcb_get_extension_data(self.conn, ptr::addr_of_mut!(ffi::xcb_input_id)) };
            // SAFETY: a non-null extension reply from xcb_get_extension_data lives as long as the connection.
            let opcode = (!data.is_null()).then(|| unsafe { &*data }).filter(|reply| reply.present != 0)?.major_opcode;
            // SAFETY: the version reply is a malloc'd block xcb hands this caller to release exactly once.
            let version = unsafe { ffi::xcb_input_xi_query_version_reply(self.conn, ffi::xcb_input_xi_query_version(self.conn, XI_MAJOR, XI_MINOR), ptr::null_mut()) };
            if version.is_null() { return None; }
            // SAFETY: the version reply was allocated by xcb for this caller and is not used after this free.
            unsafe { libc::free(version as *mut libc::c_void); }
            let mask: [u16; 4] = { let bits = 1u32 << ffi::XI_RAW_MOTION; [ffi::XI_ALL_MASTER_DEVICES, 1, bits as u16, (bits >> 16) as u16] };
            // SAFETY: the mask is one event-mask header followed by its one mask word, the layout XISelectEvents reads.
            unsafe { ffi::xcb_input_xi_select_events(self.conn, self.root, 1, mask.as_ptr()); }
            self.raw = Some(RawInput { opcode, relative: self.relative_pointers(), motion: MotionAccumulator::default() });
        }
        self.raw.as_mut()
    }

    /// Slave pointers that move relatively, from the server's device list.
    /// # C: O(devices) round trips: 1
    fn relative_pointers(&self) -> Vec<u16> {
        // SAFETY: the query-device reply is a malloc'd block xcb hands this caller to release exactly once.
        let reply = unsafe { ffi::xcb_input_xi_query_device_reply(self.conn, ffi::xcb_input_xi_query_device(self.conn, ffi::XI_ALL_DEVICES), ptr::null_mut()) };
        if reply.is_null() { return Vec::new(); }
        // SAFETY: a reply's length word counts the 4-byte units after its 32-byte header, all inside the block.
        let bytes = unsafe { std::slice::from_raw_parts(reply, 32 + 4 * u32::from_ne_bytes(*(reply.add(4) as *const [u8; 4])) as usize) };
        let found = relative_pointers(bytes);
        // SAFETY: the query-device reply was allocated by xcb for this caller and is not used after this free.
        unsafe { libc::free(reply as *mut libc::c_void); }
        found
    }

    /// Confine the pointer to `rect` (desktop coordinates) for `hwnd`, or let
    /// it go. A grab the server refuses leaves the pointer free and fails the
    /// record. # C: O(1) round trips: 1
    pub(super) fn clip_cursor(&mut self, hwnd: u32, rect: Option<Rect>) -> Result<(), BackendError> {
        self.release_clip();
        let Some(rect) = rect else { return Ok(()); };
        let xid = self.windows.get(&hwnd).ok_or(BackendError::InvalidCommand)?.xid;
        let _ = self.raw_input();
        let width = u16::try_from((rect.right - rect.left).max(1)).map_err(|_| BackendError::InvalidCommand)?;
        let height = u16::try_from((rect.bottom - rect.top).max(1)).map_err(|_| BackendError::InvalidCommand)?;
        // SAFETY: xcb_generate_id only reserves an id on this live connection.
        let window = unsafe { ffi::xcb_generate_id(self.conn) };
        let values = [1u32];
        // SAFETY: xcb_create_window copies the one override-redirect value before returning; the root is this connection's.
        unsafe {
            ffi::xcb_create_window(self.conn, 0, window, self.root, rect.left as i16, rect.top as i16, width, height, 0, ffi::WINDOW_CLASS_INPUT_ONLY, 0, ffi::CW_OVERRIDE_REDIRECT, values.as_ptr());
            ffi::xcb_map_window(self.conn, window);
        }
        // Every pointer event goes to the clipped window itself, not to
        // whichever of this client's windows is under the pointer: with
        // owner events the server hands each raw event over twice, once
        // through the grab and once through the root selection.
        // SAFETY: the grab reply is a malloc'd block xcb hands this caller to release exactly once.
        let reply = unsafe { ffi::xcb_grab_pointer_reply(self.conn, ffi::xcb_grab_pointer(self.conn, 0, xid, GRAB_EVENTS, ffi::GRAB_MODE_ASYNC, ffi::GRAB_MODE_ASYNC, window, ffi::NONE, ffi::CURRENT_TIME), ptr::null_mut()) };
        // SAFETY: a non-null grab reply is xcb's allocation for this caller, read once and freed once.
        let granted = !reply.is_null() && unsafe { (*reply).status } == ffi::GRAB_STATUS_SUCCESS;
        // SAFETY: free accepts the null pointer a failed request leaves, and the reply is not used after.
        unsafe { libc::free(reply as *mut libc::c_void); }
        if !granted {
            eprintln!("windows-compositor: pointer grab for hwnd={hwnd:#x} refused");
            // SAFETY: the clip window was created above on this connection and nothing else names it.
            unsafe { ffi::xcb_destroy_window(self.conn, window); ffi::xcb_flush(self.conn); }
            return Err(BackendError::X11);
        }
        trace::request(hwnd, xid, "clip", format_args!("{rect:?}"));
        if let Some(raw) = self.raw.as_mut() { raw.motion = MotionAccumulator::default(); }
        self.clip = Some(Clip { hwnd, window });
        self.flush();
        Ok(())
    }

    /// End any confinement. # C: O(1)
    pub(super) fn release_clip(&mut self) {
        let Some(clip) = self.clip.take() else { return; };
        // SAFETY: the grab and the clip window both belong to this connection; the window is not named again.
        unsafe { ffi::xcb_ungrab_pointer(self.conn, ffi::CURRENT_TIME); ffi::xcb_destroy_window(self.conn, clip.window); ffi::xcb_flush(self.conn); }
    }

    /// The window holding the clip, if any. # C: O(1)
    pub(super) fn clip_window(&self) -> Option<u32> { self.clip.as_ref().map(|clip| clip.hwnd) }

    /// A generic event: raw motion from a relative device becomes motion of
    /// the confined window; anything else, or motion while nothing is
    /// confined, is consumed. `raw` is released by the caller.
    /// # C: O(valuators)
    pub(super) fn translate_generic(&mut self, raw: *mut ffi::GenericEvent) -> Option<BridgeEvent> {
        let hwnd = self.clip_window()?;
        let state = self.raw.as_mut()?;
        // SAFETY: a generic event's length word counts the 4-byte units the library stored after its 36-byte head.
        let bytes = unsafe { let head = std::slice::from_raw_parts(raw as *const u8, 8); let extra = u32::from_ne_bytes(head[4..8].try_into().ok()?) as usize;
            std::slice::from_raw_parts(raw as *const u8, GENERIC_EVENT_HEADER + 4 * extra) };
        let axes = decode_raw_motion(bytes, state.opcode)?;
        if !state.relative.contains(&axes.sourceid) { return None; }
        let (dx, dy, raw_dx, raw_dy) = state.motion.feed(axes);
        if (dx, dy, raw_dx, raw_dy) == (0, 0, 0, 0) { return None; }
        Some(BridgeEvent::Motion { hwnd, delta: (dx, dy), raw: (raw_dx, raw_dy) })
    }
}
