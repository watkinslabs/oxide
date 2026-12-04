//! Compositor pointer input mutates the canonical cursor, buttons and queues.
use super::*;
use super::rawinput::{MouseTransition, RawButton, RawMouse};

const WM_XBUTTONDOWN: u32 = 0x020b;
const WM_XBUTTONUP: u32 = 0x020c;
const MK_SHIFT: u16 = 0x0004;
const MK_CONTROL: u16 = 0x0008;
const MK_XBUTTON1: u16 = 0x0020;
const MK_XBUTTON2: u16 = 0x0040;
const XBUTTON1: u32 = 1;
const XBUTTON2: u32 = 2;
const MODIFIERS: u16 = MK_SHIFT | MK_CONTROL;
const BUTTONS: u16 = MK_LBUTTON | MK_RBUTTON | MK_MBUTTON | MK_XBUTTON1 | MK_XBUTTON2;
const POINTER_FLAGS: u32 = (MODIFIERS | BUTTONS) as u32;
const MAX_MESSAGES: usize = 8;
const TRANSITIONS: [(u16, u32, u32, u32, RawButton); 5] = [
    (MK_LBUTTON, WM_LBUTTONDOWN, WM_LBUTTONUP, 0, RawButton::Left),
    (MK_RBUTTON, WM_RBUTTONDOWN, WM_RBUTTONUP, 0, RawButton::Right),
    (MK_MBUTTON, WM_MBUTTONDOWN, WM_MBUTTONUP, 0, RawButton::Middle),
    (MK_XBUTTON1, WM_XBUTTONDOWN, WM_XBUTTONUP, XBUTTON1, RawButton::X1),
    (MK_XBUTTON2, WM_XBUTTONDOWN, WM_XBUTTONUP, XBUTTON2, RawButton::X2),
];

impl WindowManager {
    /// Surface-relative source coordinates become screen cursor state; capture
    /// redirects delivery, not coordinate origin. Every pointer message is
    /// queued in screen coordinates, because the hit test that decides whether
    /// this click is a client or a nonclient one has not run yet: the
    /// retrieval sends `WM_NCHITTEST` on the screen point and translates to
    /// client coordinates only for the answers that name the client area.
    /// Queue capacity is admitted before any cursor/button/message mutation.
    /// Answers the raw record the transition reports, which the desktop's raw
    /// dispatch hands to every registered process.
    /// # C: O(windows³ + queues); # Sleeps: no
    pub fn post_compositor_pointer(&mut self, source: WindowId, x: i32, y: i32, buttons: u32, wheel_delta: i32, hwheel_delta: i32) -> Result<Option<RawMouse>, WindowError> {
        self.get(source).ok_or(WindowError::NoSuchWindow)?;
        let origin = self.rect(source).ok_or(WindowError::NoSuchWindow)?;
        if buttons & !POINTER_FLAGS != 0 || i16::try_from(wheel_delta).is_err() || i16::try_from(hwheel_delta).is_err() { return Err(WindowError::InvalidParent); }
        // A child's rectangle is stated in its parent's client space, so its
        // own left/top is an offset inside the parent and not a screen
        // position. Taking it for one puts every pointer message a control
        // reports at the parent's offset instead of the control's place on the
        // screen, and the hit test at retrieval then answers for a point the
        // control does not cover: the control is dead to the pointer. Every
        // ancestor's client origin comes from the canonical mapping owner.
        let ancestors = match self.get(source).ok_or(WindowError::NoSuchWindow)?.parent {
            Some(parent) => self.client_origin(parent).ok_or(WindowError::NoSuchWindow)?,
            None => (0, 0),
        };
        let screen = (ancestors.0.checked_add(origin.left).and_then(|left| left.checked_add(x)).ok_or(WindowError::InvalidParent)?,
            ancestors.1.checked_add(origin.top).and_then(|top| top.checked_add(y)).ok_or(WindowError::InvalidParent)?);
        // An absolute report's raw delta is its distance from the cursor
        // before the clip rectangle holds the cursor back.
        let raw = (screen.0.saturating_sub(self.cursor.0), screen.1.saturating_sub(self.cursor.1));
        self.pointer_input(source, screen, buttons as u16, wheel_delta as i16, hwheel_delta as i16, raw)
    }

    /// One relative report from a device the display reads directly: the
    /// cursor moves by `delta` and the raw stream reports `raw`, the device's
    /// own unaccelerated motion. Buttons and modifiers stand as they are.
    /// # C: O(windows³ + queues); # Sleeps: no
    pub fn post_compositor_motion(&mut self, source: WindowId, delta: (i32, i32), raw: (i32, i32)) -> Result<Option<RawMouse>, WindowError> {
        self.get(source).ok_or(WindowError::NoSuchWindow)?;
        let screen = (self.cursor.0.saturating_add(delta.0), self.cursor.1.saturating_add(delta.1));
        self.pointer_input(source, screen, self.buttons, 0, 0, raw)
    }

    /// The cursor point a requested one lands on: inside the clip rectangle
    /// while one is installed. # C: O(1)
    pub(super) fn clipped_point(&self, point: (i32, i32)) -> (i32, i32) {
        let Some(clip) = self.cursor_clip else { return point; };
        let axis = |value: i32, low: i32, high: i32| value.min(if high > low { high - 1 } else { low }).max(low);
        (axis(point.0, clip.left, clip.right), axis(point.1, clip.top, clip.bottom))
    }

    /// # C: O(windows³ + queues); # Sleeps: no
    fn pointer_input(&mut self, source: WindowId, requested: (i32, i32), buttons: u16, wheel_delta: i16, hwheel_delta: i16, raw: (i32, i32)) -> Result<Option<RawMouse>, WindowError> {
        let screen = self.clipped_point(requested);
        // Native child surfaces supply coordinates, not the hit-test boundary.
        // Retain the whole top-level scope so a transparent child can yield
        // to a sibling. Queue ownership follows the innermost point candidate.
        let target = self.capture.or_else(|| self.ancestor(source, GA_ROOT)).ok_or(WindowError::NoSuchWindow)?;
        let recipient = if self.capture.is_some() { target }
            else { self.input_window_from_point(target, screen.0, screen.1).unwrap_or(target) };
        let owner = self.get(recipient).ok_or(WindowError::NoSuchWindow)?.owner_tid;
        let mut flags = (self.buttons & BUTTONS) | (buttons & MODIFIERS);
        let mut messages = [WinMessage { hwnd: Some(target), message: 0, wparam: 0, lparam: 0 }; MAX_MESSAGES];
        let mut count = 0;
        let mut append = |message, wparam, point: (i32, i32)| {
            messages[count] = WinMessage { hwnd: Some(target), message, wparam, lparam: mouse_lparam(point.0, point.1) };
            count += 1;
        };
        let mut transition = MouseTransition { dx: raw.0, dy: raw.1, wheel: wheel_delta, hwheel: hwheel_delta, ..MouseTransition::default() };
        if screen != self.cursor || (self.buttons ^ buttons) & MODIFIERS != 0 {
            append(WM_MOUSEMOVE, flags as u64, screen);
        }
        for (bit, down, up, xbutton, button) in TRANSITIONS {
            if (self.buttons ^ buttons) & bit == 0 { continue; }
            let pressed = buttons & bit != 0;
            if pressed { flags |= bit; } else { flags &= !bit; }
            transition.press(button, pressed);
            append(if pressed { down } else { up }, flags as u64 | ((xbutton as u64) << 16), screen);
        }
        if wheel_delta != 0 {
            append(WM_MOUSEWHEEL, buttons as u64 | (((wheel_delta as u16) as u64) << 16), screen);
        }
        // A tilt wheel is its own axis and its own message; both axes can move
        // in one report and neither stands in for the other.
        if hwheel_delta != 0 {
            append(WM_MOUSEHWHEEL, buttons as u64 | (((hwheel_delta as u16) as u64) << 16), screen);
        }
        // A process that asked for raw input with no legacy messages takes
        // the cursor and button state of this report but none of its messages.
        if self.raw_input.mouse_no_legacy() { count = 0; }
        if !self.queue_has_capacity(owner, count) { return Err(WindowError::QueueFull); }
        let pos = screen;
        let queue = &mut self.queues.iter_mut().find(|(tid, _)| *tid == owner).ok_or(WindowError::NoSuchWindow)?.1;
        for message in &messages[..count] {
            queue.post_with_bits(*message, queue_status::hardware_bit(message.message), pos).map_err(|_| WindowError::QueueFull)?;
        }

        self.cursor = screen; self.buttons = buttons;
        Ok(transition.raw())
    }
}

#[cfg(test)]
#[path = "tests/compositor_pointer.rs"]
mod tests;
