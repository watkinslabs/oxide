//! One raw input record: what a hardware mouse transition reports, which
//! process registrations admit it, and the `RAWINPUT` bytes a reader receives.

use super::{RawRegistration, RawRegistrations, MOUSE_HANDLE, RAWINPUTHEADER_BYTES, RIDEV_INPUTSINK, RIDEV_NOLEGACY, RIM_TYPEMOUSE};
use super::super::WindowId;

pub const WM_INPUT: u32 = 0x00ff;
/// `wParam` of a raw message: the receiving process is in the foreground, or
/// it receives the input only because it asked for background input.
pub const RIM_INPUT: u64 = 0;
pub const RIM_INPUTSINK: u64 = 1;

pub const RI_MOUSE_LEFT_BUTTON_DOWN: u16 = 0x0001;
pub const RI_MOUSE_LEFT_BUTTON_UP: u16 = 0x0002;
pub const RI_MOUSE_RIGHT_BUTTON_DOWN: u16 = 0x0004;
pub const RI_MOUSE_RIGHT_BUTTON_UP: u16 = 0x0008;
pub const RI_MOUSE_MIDDLE_BUTTON_DOWN: u16 = 0x0010;
pub const RI_MOUSE_MIDDLE_BUTTON_UP: u16 = 0x0020;
pub const RI_MOUSE_BUTTON_4_DOWN: u16 = 0x0040;
pub const RI_MOUSE_BUTTON_4_UP: u16 = 0x0080;
pub const RI_MOUSE_BUTTON_5_DOWN: u16 = 0x0100;
pub const RI_MOUSE_BUTTON_5_UP: u16 = 0x0200;
pub const RI_MOUSE_WHEEL: u16 = 0x0400;
pub const RI_MOUSE_HORIZONTAL_WHEEL: u16 = 0x0800;
/// Motion is reported as a delta since the previous record.
pub const MOUSE_MOVE_RELATIVE: u16 = 0x0000;

/// HID usage page and usage a mouse registration names.
pub const USAGE_PAGE_GENERIC: u16 = 0x01;
pub const USAGE_GENERIC_MOUSE: u16 = 0x02;

/// `RAWMOUSE` on the 64-bit client ABI.
pub const RAWMOUSE_BYTES: usize = 24;
/// `RAWINPUT`: the header followed by its widest data arm.
pub const RAWINPUT_BYTES: usize = RAWINPUTHEADER_BYTES + RAWMOUSE_BYTES;
/// Each record a buffered read packs starts on this boundary.
pub const RAWINPUT_ALIGN: usize = 8;

/// `RAWMOUSE`. # C: O(1)
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RawMouse { pub flags: u16, pub button_flags: u16, pub button_data: u16, pub raw_buttons: u32,
    pub last_x: i32, pub last_y: i32, pub extra: u32 }

/// One queued raw record: the device, the `wParam` it was delivered with and
/// the device data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RawRecord { pub device: u64, pub wparam: u64, pub mouse: RawMouse }

/// Which button transition each raw flag pair reports: (down, up).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RawButton { Left, Right, Middle, X1, X2 }

impl RawButton {
    /// # C: O(1)
    const fn flags(self) -> (u16, u16) {
        match self {
            Self::Left => (RI_MOUSE_LEFT_BUTTON_DOWN, RI_MOUSE_LEFT_BUTTON_UP),
            Self::Right => (RI_MOUSE_RIGHT_BUTTON_DOWN, RI_MOUSE_RIGHT_BUTTON_UP),
            Self::Middle => (RI_MOUSE_MIDDLE_BUTTON_DOWN, RI_MOUSE_MIDDLE_BUTTON_UP),
            Self::X1 => (RI_MOUSE_BUTTON_4_DOWN, RI_MOUSE_BUTTON_4_UP),
            Self::X2 => (RI_MOUSE_BUTTON_5_DOWN, RI_MOUSE_BUTTON_5_UP),
        }
    }
}

/// One hardware mouse transition as the raw stream sees it: a motion delta,
/// the buttons that changed, and the wheel axes. Every transition the legacy
/// messages describe is folded into one record.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MouseTransition { pub dx: i32, pub dy: i32, pub buttons: u16, pub wheel: i16, pub hwheel: i16 }

impl MouseTransition {
    /// # C: O(1)
    pub fn press(&mut self, button: RawButton, down: bool) {
        let (pressed, released) = button.flags();
        self.buttons |= if down { pressed } else { released };
    }

    /// The `RAWMOUSE` a transition reports, or nothing when it reports no
    /// motion, no button and no wheel: a record is only made for a change.
    /// One record carries one wheel axis' delta; the vertical axis wins when a
    /// report moves both, as the delta shares one field. # C: O(1)
    pub fn raw(&self) -> Option<RawMouse> {
        let mut raw = RawMouse { flags: MOUSE_MOVE_RELATIVE, button_flags: self.buttons, last_x: self.dx, last_y: self.dy, ..RawMouse::default() };
        if self.hwheel != 0 { raw.button_flags |= RI_MOUSE_HORIZONTAL_WHEEL; raw.button_data = self.hwheel as u16; }
        if self.wheel != 0 { raw.button_flags |= RI_MOUSE_WHEEL; raw.button_data = self.wheel as u16; }
        (raw.last_x != 0 || raw.last_y != 0 || raw.button_flags != 0).then_some(raw)
    }
}

impl RawRegistrations {
    /// # C: O(N_registrations)
    fn find(&self, usage_page: u16, usage: u16) -> Option<RawRegistration> {
        self.entries().iter().copied().find(|entry| entry.usage_page == usage_page && entry.usage == usage)
    }

    /// Whether, and where, this process receives one raw mouse record: the
    /// foreground process receives it for any mouse registration, any other
    /// process only when it asked for background input, and then flagged as
    /// such. Answers the registration's target window and the `wParam`.
    /// # C: O(N_registrations)
    pub fn admit_mouse(&self, foreground: bool) -> Option<(Option<WindowId>, u64)> {
        let device = self.find(USAGE_PAGE_GENERIC, USAGE_GENERIC_MOUSE)?;
        if foreground { return Some((device.target, RIM_INPUT)); }
        (device.flags & RIDEV_INPUTSINK != 0).then_some((device.target, RIM_INPUTSINK))
    }

    /// A mouse registration asking for no legacy messages withholds the
    /// pointer messages from this process. # C: O(N_registrations)
    pub fn mouse_no_legacy(&self) -> bool {
        self.find(USAGE_PAGE_GENERIC, USAGE_GENERIC_MOUSE).is_some_and(|device| device.flags & RIDEV_NOLEGACY != 0)
    }
}

impl RawRecord {
    /// A mouse record from the desktop mouse. # C: O(1)
    pub const fn mouse(mouse: RawMouse, wparam: u64) -> Self { Self { device: MOUSE_HANDLE, wparam, mouse } }

    /// Bytes of the record's data arm. # C: O(1)
    pub const fn data_bytes(&self) -> usize { RAWMOUSE_BYTES }

    /// `dwSize` of the record: header plus data. # C: O(1)
    pub const fn size(&self) -> usize { RAWINPUTHEADER_BYTES + self.data_bytes() }

    /// The record as `RAWINPUT`, header first. # C: O(1)
    pub fn encode(&self) -> [u8; RAWINPUT_BYTES] {
        let mut bytes = [0u8; RAWINPUT_BYTES];
        bytes[0..4].copy_from_slice(&RIM_TYPEMOUSE.to_le_bytes());
        bytes[4..8].copy_from_slice(&(self.size() as u32).to_le_bytes());
        bytes[8..16].copy_from_slice(&self.device.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.wparam.to_le_bytes());
        let m = &self.mouse;
        let data = &mut bytes[RAWINPUTHEADER_BYTES..];
        data[0..2].copy_from_slice(&m.flags.to_le_bytes());
        data[4..6].copy_from_slice(&m.button_flags.to_le_bytes());
        data[6..8].copy_from_slice(&m.button_data.to_le_bytes());
        data[8..12].copy_from_slice(&m.raw_buttons.to_le_bytes());
        data[12..16].copy_from_slice(&m.last_x.to_le_bytes());
        data[16..20].copy_from_slice(&m.last_y.to_le_bytes());
        data[20..24].copy_from_slice(&m.extra.to_le_bytes());
        bytes
    }
}
