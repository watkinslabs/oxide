//! 31gd: little-endian stream records; codecs use byte slices, never native layout.
extern crate alloc;
use alloc::vec::Vec;
pub mod caret;
pub mod client_surface;
pub mod extended_frame;
pub mod icon;
pub mod keymap;
pub mod managed;
pub mod title;
pub mod wm_state;

pub const MAGIC: u32 = 0x4342584f;
pub const VERSION: u16 = 1;
pub const HEADER_LEN: usize = 32;
pub const MAX_PAYLOAD: usize = 32 * 1024 * 1024;
pub const MAX_QUEUED_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_QUEUED_RECORDS: usize = 64;
pub const SOCKET_CAP: usize = 256 * 1024;
pub const MAX_MONITORS: usize = 32;
pub const MAX_TITLE: usize = 4096;
pub const MAX_DIMENSION: u32 = 8192;
pub const PIXEL_BGRA8888: u32 = 1;
/// The session display's address a bind publishes on the session desktop
/// (`31e§6`): `NAME=value` strings, each NUL-terminated, names from
/// `DISPLAY_VARIABLES`, at most `MAX_DISPLAY_ADDRESS` bytes in all. Selector
/// `BindCompositor`: a0 the bridge fd, a1 the block, a2 its length.
pub const DISPLAY_VARIABLES: [&str; 2] = ["DISPLAY", "XAUTHORITY"];
pub const MAX_DISPLAY_ADDRESS: usize = 4096;

/// Payloads below list fields in wire order. Integers are little endian.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Opcode {
    /// i32 x,y; u32 width,height; u64 parent; u32 style,ex_style.
    Create = 1,
    /// Empty.
    Destroy = 2,
    /// u32 visible (0 or 1).
    Visibility = 3,
    /// UTF-8, no trailing NUL.
    Title = 4,
    /// i32 x,y; u32 width,height.
    Geometry = 5,
    /// u32 surface width,height; u32 stride,format of the carried sub-image;
    /// i32 damage left,top,right,bottom; stride*damage height owned bytes.
    Frame = 6,
    /// u64 insertion; u32 flags (1 order, 2 activate); u32 reserved=0.
    Position = 7,
    /// Generation-stamped RGB-XOR caret snapshot.
    Caret = 8,
    /// u64 native parent (zero desktop); Rect window in new parent coordinates.
    Reparent = 9,
    /// Empty: the window's paint burst has ended. Every frame sent for the
    /// window before this record together is a complete picture of it; a
    /// display that waits to show a window until it is whole waits for this.
    Commit = 10,
    /// The window's icon images in `_NET_WM_ICON` layout (`icon`); empty
    /// when it has none.
    Icon = 11,
    /// The window's extended-frame band (`extended_frame`): the part of its
    /// surface composed over frame material where the window left it clear.
    ExtendedFrame = 12,
    /// A client surface placed over, or detached from, the window's client
    /// area (`client_surface`).
    ClientSurface = 13,
    /// u32 confined (0 release, 1 confine); i32 left,top,right,bottom: the
    /// cursor clip rectangle in desktop coordinates, right and bottom
    /// exclusive. While confined the display holds the pointer inside the
    /// rectangle and reports device motion as `Motion`.
    ClipCursor = 14,
    /// u32 opacity: the window's constant alpha in `_NET_WM_WINDOW_OPACITY`
    /// units (`OPAQUE` fully opaque, 0 fully transparent).
    Opacity = 15,
    /// A managed top level's window-manager state (`wm_state`): u32 state
    /// (fullscreen, maximized), u32 `_MOTIF_WM_HINTS` decorations.
    WmState = 16,
    /// u32 count; count records of Rect monitor, Rect workarea (each i32 x,y; u32 width,height).
    Monitors = 0x101,
    /// i32 x,y; u32 width,height.
    Configure = 0x102,
    /// u32 scan (E0 keys carry `keymap::SCAN_E0`, E1 keys `keymap::SCAN_E1`),
    /// pressed (0/1), modifiers (key-lParam previous-state bit), locks (the
    /// `keymap::LOCK_*` keys on before this transition).
    /// The display reports the physical key; the virtual key it is belongs to
    /// the keyboard layout of the thread receiving it.
    Key = 0x103,
    // 0x104 is unassigned: the display reports keys, never the characters
    // they make; characters come from TranslateMessage.
    /// i32 x,y; u32 buttons; i32 wheel_delta.
    Pointer = 0x105,
    /// Empty: request WM_CLOSE; does not destroy the window.
    Close = 0x106,
    /// u32 status (0 success, nonzero backend failure); header sequence acknowledges one outbound record.
    Ack = 0x107,
    /// u32 active (0 deactivate, 1 activate); HWND identifies a top-level window.
    Focus = 0x108,
    /// i32 x,y; u32 width,height: the display has lost the pixels of that
    /// rectangle of the window and cannot restore them from what it retains.
    Damage = 0x109,
    /// Desktop scoped: the display's keyboard layouts (`keymap`).
    Keymap = 0x10a,
    /// i32 dx,dy; i32 raw dx,dy: one relative pointer report while the
    /// cursor is confined, as pointer motion and as the device's own
    /// unaccelerated motion.
    Motion = 0x10b,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error { Header, Version, Opcode, Length, Payload, Overflow, Allocation }

/// `Opacity` of a window shown without constant alpha.
pub const OPAQUE: u32 = u32::MAX;

pub const POSITION_ORDER: u32 = 1;
pub const POSITION_ACTIVATE: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header { pub opcode: Opcode, pub length: u32, pub sequence: u64, pub hwnd: u64 }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect { pub x: i32, pub y: i32, pub width: u32, pub height: u32 }

/// The `ClipCursor` record: absent releases the confinement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClipCursor { pub rect: Option<(i32, i32, i32, i32)> }

impl ClipCursor {
    /// # C: O(1)
    pub fn encode(self) -> Vec<u8> {
        let (confined, (left, top, right, bottom)) = match self.rect { Some(rect) => (1u32, rect), None => (0, (0, 0, 0, 0)) };
        let mut out = Vec::with_capacity(20);
        out.extend_from_slice(&confined.to_le_bytes());
        for value in [left, top, right, bottom] { out.extend_from_slice(&value.to_le_bytes()); }
        out
    }
    /// An inverted rectangle confines nothing and is refused. # C: O(1)
    pub fn decode(p: &[u8]) -> Result<Self, Error> {
        if p.len() != 20 { return Err(Error::Length); }
        let word = |at| u32_at(p, at).map(|value| value as i32);
        let rect = (word(4)?, word(8)?, word(12)?, word(16)?);
        match u32_at(p, 0)? {
            0 => Ok(Self { rect: None }),
            1 if rect.0 <= rect.2 && rect.1 <= rect.3 => Ok(Self { rect: Some(rect) }),
            _ => Err(Error::Payload),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Monitor { pub monitor: Rect, pub workarea: Rect }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record { pub header: Header, pub payload: Vec<u8> }

/// # C: O(1)
pub fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    let end = offset.checked_add(4).ok_or(Error::Overflow)?;
    Ok(u32::from_le_bytes(bytes.get(offset..end).ok_or(Error::Length)?.try_into().map_err(|_| Error::Length)?))
}
/// # C: O(1)
pub fn u64_at(bytes: &[u8], offset: usize) -> Result<u64, Error> {
    let end = offset.checked_add(8).ok_or(Error::Overflow)?;
    Ok(u64::from_le_bytes(bytes.get(offset..end).ok_or(Error::Length)?.try_into().map_err(|_| Error::Length)?))
}

impl Opcode {
    /// # C: O(1)
    pub fn decode(value: u16) -> Result<Self, Error> {
        Ok(match value { 1 => Self::Create, 2 => Self::Destroy, 3 => Self::Visibility,
            4 => Self::Title, 5 => Self::Geometry, 6 => Self::Frame, 7 => Self::Position, 8 => Self::Caret, 9 => Self::Reparent, 10 => Self::Commit, 11 => Self::Icon, 12 => Self::ExtendedFrame, 13 => Self::ClientSurface, 14 => Self::ClipCursor, 15 => Self::Opacity, 16 => Self::WmState, 0x101 => Self::Monitors,
            0x102 => Self::Configure, 0x103 => Self::Key,
            0x105 => Self::Pointer, 0x106 => Self::Close, 0x107 => Self::Ack, 0x108 => Self::Focus, 0x109 => Self::Damage, 0x10a => Self::Keymap, 0x10b => Self::Motion, _ => return Err(Error::Opcode) })
    }
    /// # C: O(1)
    pub fn from_backend(self) -> bool { (self as u16) >= Self::Monitors as u16 }
    /// Records about the desktop rather than one window carry no HWND. # C: O(1)
    pub fn desktop_scoped(self) -> bool { matches!(self, Self::Monitors | Self::Keymap) }
}

impl Header {
    /// Header bytes: magic:u32, version:u16, opcode:u16, length:u32,
    /// reserved:u32=0, sequence:u64, hwnd:u64. # C: O(1)
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != HEADER_LEN || u32_at(bytes, 0)? != MAGIC || u32_at(bytes, 12)? != 0 { return Err(Error::Header); }
        if u16::from_le_bytes([bytes[4], bytes[5]]) != VERSION { return Err(Error::Version); }
        let header = Self { opcode: Opcode::decode(u16::from_le_bytes([bytes[6], bytes[7]]))?,
            length: u32_at(bytes, 8)?, sequence: u64_at(bytes, 16)?, hwnd: u64_at(bytes, 24)? };
        header.validate()?;
        Ok(header)
    }
    /// Length screening runs before payload allocation. # C: O(1)
    pub fn validate(self) -> Result<(), Error> {
        let n = self.length as usize;
        if n > MAX_PAYLOAD || self.sequence == 0 { return Err(Error::Length); }
        if self.opcode.desktop_scoped() != (self.hwnd == 0) { return Err(Error::Payload); }
        let valid = match self.opcode {
            Opcode::Create => n == 32,
            Opcode::Reparent => n == 24,
            Opcode::Destroy | Opcode::Close | Opcode::Commit => n == 0,
            Opcode::Visibility | Opcode::Ack | Opcode::Focus | Opcode::Opacity => n == 4,
            Opcode::Geometry | Opcode::Configure | Opcode::Key | Opcode::Position | Opcode::Damage => n == 16,
            // Position, buttons, and both wheel axes: a tilt wheel is a
            // separate axis, not a second reading of the vertical one.
            Opcode::Pointer | Opcode::ClipCursor => n == 20,
            Opcode::Motion => n == 16,
            Opcode::Title => n <= MAX_TITLE,
            Opcode::Frame => n >= FRAME_HEADER_BYTES,
            Opcode::Caret => n >= caret::HEADER_BYTES && n <= caret::HEADER_BYTES + caret::MAX_MASK_BYTES,
            Opcode::Icon => n <= icon::MAX_BYTES,
            Opcode::ExtendedFrame => n == extended_frame::PAYLOAD_BYTES,
            Opcode::ClientSurface => n == client_surface::PAYLOAD_BYTES,
            Opcode::WmState => n == wm_state::PAYLOAD_BYTES,
            Opcode::Monitors => n >= 4 && n <= 4 + MAX_MONITORS * 32 && (n - 4) % 32 == 0,
            Opcode::Keymap => n <= keymap::MAX_BYTES,
        };
        if valid { Ok(()) } else { Err(Error::Length) }
    }
    /// # C: O(1)
    pub fn encode(self) -> Result<[u8; HEADER_LEN], Error> {
        self.validate()?;
        let mut out = [0; HEADER_LEN];
        out[0..4].copy_from_slice(&MAGIC.to_le_bytes()); out[4..6].copy_from_slice(&VERSION.to_le_bytes());
        out[6..8].copy_from_slice(&(self.opcode as u16).to_le_bytes()); out[8..12].copy_from_slice(&self.length.to_le_bytes());
        out[16..24].copy_from_slice(&self.sequence.to_le_bytes()); out[24..32].copy_from_slice(&self.hwnd.to_le_bytes());
        Ok(out)
    }
}

impl Rect {
    /// Positive monitor/pixel rectangle. # C: O(1)
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let r = Self::decode_window(bytes)?; r.validate()?; Ok(r)
    }
    /// Window extents may be zero before layout; signed exclusive ends cannot wrap. # C: O(1)
    pub fn decode_window(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 16 { return Err(Error::Length); }
        let r = Self { x: u32_at(bytes, 0)? as i32, y: u32_at(bytes, 4)? as i32,
            width: u32_at(bytes, 8)?, height: u32_at(bytes, 12)? };
        r.validate_window()?; Ok(r)
    }
    /// Monitor workareas and pixel buffers require positive extents. # C: O(1)
    pub fn validate(self) -> Result<(), Error> {
        if self.width == 0 || self.height == 0 { return Err(Error::Payload); }
        self.validate_window()
    }
    /// Zero-sized HWNDs retain their real geometry without invented backing dimensions. # C: O(1)
    pub fn validate_window(self) -> Result<(), Error> {
        if self.width > MAX_DIMENSION || self.height > MAX_DIMENSION { return Err(Error::Payload); }
        self.x.checked_add(self.width as i32).ok_or(Error::Overflow)?;
        self.y.checked_add(self.height as i32).ok_or(Error::Overflow)?; Ok(())
    }
    /// Positive monitor/pixel rectangle. # C: O(1)
    pub fn encode(self) -> Result<[u8; 16], Error> {
        self.validate()?; self.encode_window()
    }
    /// Window geometry, including logical 0x0 child windows. # C: O(1)
    pub fn encode_window(self) -> Result<[u8; 16], Error> {
        self.validate_window()?; let mut out = [0; 16];
        for (i, value) in [self.x as u32, self.y as u32, self.width, self.height].iter().enumerate() { out[i*4..i*4+4].copy_from_slice(&value.to_le_bytes()); }
        Ok(out)
    }
}

/// Fixed fields a frame payload carries before its pixels: the surface
/// extent, the carried sub-image's stride and format, then the damage
/// rectangle the pixels belong to.
pub const FRAME_HEADER_BYTES: usize = 32;

/// The damaged sub-rectangle of one frame's surface, and the only part of it
/// the payload carries. The receiver retains the surface across frames, so a
/// re-expose repaints from its own copy rather than from a resend.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Damage { pub left: i32, pub top: i32, pub right: i32, pub bottom: i32 }

impl Damage {
    /// Non-empty and inside the surface it names. # C: O(1)
    pub fn valid(self, width: u32, height: u32) -> bool {
        self.left >= 0 && self.top >= 0 && self.left < self.right && self.top < self.bottom
            && i64::from(self.right) <= i64::from(width) && i64::from(self.bottom) <= i64::from(height)
    }
    /// # C: O(1)
    pub fn encode(self) -> [u8; 16] {
        let mut out = [0; 16];
        for (i, value) in [self.left, self.top, self.right, self.bottom].iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
        out
    }
    /// # C: O(1)
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self { left: u32_at(bytes, 0)? as i32, top: u32_at(bytes, 4)? as i32,
            right: u32_at(bytes, 8)? as i32, bottom: u32_at(bytes, 12)? as i32 })
    }
}

/// Pixel bytes one frame payload carries: whole rows of its damage rectangle
/// at the payload's own stride, never the surface's. A payload that claims a
/// sub-rectangle outside the surface, or a byte count that does not match the
/// extent and stride it states, describes pixels the sender did not send.
/// # C: O(1)
pub fn frame_pixel_len(width: u32, height: u32, stride: u32, format: u32, damage: Damage) -> Result<usize, Error> {
    Rect { x: 0, y: 0, width, height }.validate()?;
    if !damage.valid(width, height) { return Err(Error::Payload); }
    let row = ((damage.right - damage.left) as u32).checked_mul(4).ok_or(Error::Overflow)?;
    if format != PIXEL_BGRA8888 || stride % 4 != 0 || stride < row { return Err(Error::Payload); }
    let n = (stride as usize).checked_mul((damage.bottom - damage.top) as usize).ok_or(Error::Overflow)?;
    if n > MAX_PAYLOAD - FRAME_HEADER_BYTES { return Err(Error::Length); } Ok(n)
}

impl Record {
    /// # C: O(payload length)
    pub fn new(opcode: Opcode, sequence: u64, hwnd: u64, payload: Vec<u8>) -> Result<Self, Error> {
        let length = u32::try_from(payload.len()).map_err(|_| Error::Length)?;
        let record = Self { header: Header { opcode, length, sequence, hwnd }, payload };
        record.validate()?; Ok(record)
    }
    /// # C: O(payload length)
    pub fn validate(&self) -> Result<(), Error> {
        self.header.validate()?;
        let p = &self.payload;
        if p.len() != self.header.length as usize { return Err(Error::Length); }
        match self.header.opcode {
            Opcode::Create | Opcode::Geometry | Opcode::Configure => { Rect::decode_window(&p[..16])?; }
            // A lost rectangle with no area names no pixels; a window whose
            // own extent may still be zero is a different statement.
            Opcode::Damage => { Rect::decode(&p[..16])?; }
            Opcode::Reparent => { Rect::decode_window(&p[8..])?; if u64_at(p,0)? > u32::MAX as u64 || u64_at(p,0)? == self.header.hwnd { return Err(Error::Payload); } }
            Opcode::Visibility | Opcode::Focus => { if u32_at(p, 0)? > 1 { return Err(Error::Payload); } }
            Opcode::Position => {
                let flags = u32_at(p, 8)?;
                if flags & !(POSITION_ORDER | POSITION_ACTIVATE) != 0 || u32_at(p, 12)? != 0
                    || (flags & POSITION_ORDER == 0 && u64_at(p, 0)? != 0) { return Err(Error::Payload); }
            }
            Opcode::Key => {
                let scan = u32_at(p, 0)?;
                if scan >= keymap::SCAN_LIMIT || scan & 0xff == 0 || u32_at(p, 4)? > 1 || u32_at(p, 12)? & !keymap::LOCKS != 0 { return Err(Error::Payload); }
            }
            Opcode::Keymap => { keymap::Keymap::decode(p)?; }
            Opcode::Title => { if p.contains(&0) || core::str::from_utf8(p).is_err() { return Err(Error::Payload); } }
            Opcode::Frame => {
                let (width, height) = (u32_at(p, 0)?, u32_at(p, 4)?);
                let damage = Damage::decode(&p[16..FRAME_HEADER_BYTES])?;
                let n = frame_pixel_len(width, height, u32_at(p, 8)?, u32_at(p, 12)?, damage)?;
                if p.len() != FRAME_HEADER_BYTES + n { return Err(Error::Length); }
            }
            Opcode::Monitors => { self.monitors()?; }
            Opcode::Caret => caret::validate_payload(p)?,
            Opcode::Icon => icon::validate_payload(p)?,
            Opcode::ExtendedFrame => { extended_frame::ExtendedFrame::decode(p)?; }
            Opcode::ClientSurface => { client_surface::ClientSurface::decode(p)?; }
            Opcode::ClipCursor => { ClipCursor::decode(p)?; }
            Opcode::WmState => { wm_state::WmState::decode(p)?; }
            _ => {}
        } Ok(())
    }
    /// Empty monitor vector explicitly invalidates the desktop snapshot. # C: O(monitors)
    pub fn monitors(&self) -> Result<Vec<Monitor>, Error> {
        if self.header.opcode != Opcode::Monitors { return Err(Error::Opcode); }
        let count = u32_at(&self.payload, 0)? as usize;
        if count > MAX_MONITORS || self.payload.len() != 4 + count * 32 { return Err(Error::Length); }
        let mut out = Vec::new(); out.try_reserve_exact(count).map_err(|_| Error::Allocation)?;
        for p in self.payload[4..].chunks_exact(32) {
            let monitor = Rect::decode(&p[..16])?; let workarea = Rect::decode(&p[16..])?;
            if workarea.x < monitor.x || workarea.y < monitor.y
                || workarea.x as i64 + workarea.width as i64 > monitor.x as i64 + monitor.width as i64
                || workarea.y as i64 + workarea.height as i64 > monitor.y as i64 + monitor.height as i64 { return Err(Error::Payload); }
            out.push(Monitor { monitor, workarea });
        } Ok(out)
    }
    /// # C: O(payload length)
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?; let mut out = Vec::new();
        out.try_reserve_exact(HEADER_LEN + self.payload.len()).map_err(|_| Error::Allocation)?;
        out.extend_from_slice(&self.header.encode()?); out.extend_from_slice(&self.payload); Ok(out)
    }
}

#[cfg(test)]
#[path = "nt_compositor/tests/focus.rs"]
mod focus_tests;

#[cfg(test)]
#[path = "nt_compositor/tests/position.rs"]
mod position_tests;

#[cfg(test)]
#[path = "nt_compositor/tests/damage.rs"]
mod damage_tests;

#[cfg(test)]
#[path="nt_compositor/tests/reparent.rs"]
mod reparent_tests;

#[cfg(test)]
#[path="nt_compositor/tests/extended_frame.rs"]
mod extended_frame_tests;

#[cfg(test)]
#[path="nt_compositor/tests/client_surface.rs"]
mod client_surface_tests;

#[cfg(test)]
#[path="nt_compositor/tests/commit.rs"]
mod commit_tests;

#[cfg(test)]
#[path="nt_compositor/tests/wm_state.rs"]
mod wm_state_tests;

#[cfg(test)]
#[path="nt_compositor/tests/key_only.rs"]
mod key_only_tests;

#[cfg(test)]
#[path="nt_compositor/tests/clip_cursor.rs"]
mod clip_cursor_tests;
