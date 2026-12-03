//! Client surface of one window (`31gb§2`): a native X11 window the process's
//! Vulkan WSI presents into, placed over the window's client area. Payload:
//! u32 xid, u32 state (0 detach, 1 place), then the client rectangle in the
//! window's own coordinates (i32 x,y; u32 width,height). A detach carries a
//! zero rectangle. The display places, sizes and stacks the XID; the process
//! that created it never moves it.
use super::{u32_at, Error, Rect};
use alloc::vec::Vec;

pub const PAYLOAD_BYTES: usize = 24;
pub const STATE_DETACH: u32 = 0;
pub const STATE_PLACE: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientSurface {
    /// Place `xid` over `rect` of the window; an empty rectangle hides it.
    Place { xid: u32, rect: Rect },
    /// The surface left the window; the display stops placing `xid`.
    Detach { xid: u32 },
}

impl ClientSurface {
    /// # C: O(1)
    pub fn xid(self) -> u32 { match self { Self::Place { xid, .. } | Self::Detach { xid } => xid } }
    /// # C: O(1)
    pub fn encode(self) -> Result<Vec<u8>, Error> {
        let (xid, state, rect) = match self {
            Self::Place { xid, rect } => (xid, STATE_PLACE, rect),
            Self::Detach { xid } => (xid, STATE_DETACH, Rect { x: 0, y: 0, width: 0, height: 0 }),
        };
        let mut out = Vec::with_capacity(PAYLOAD_BYTES);
        out.extend_from_slice(&xid.to_le_bytes()); out.extend_from_slice(&state.to_le_bytes());
        out.extend_from_slice(&rect.encode_window()?);
        let decoded = Self::decode(&out)?;
        if decoded != self { return Err(Error::Payload); }
        Ok(out)
    }
    /// # C: O(1)
    pub fn decode(p: &[u8]) -> Result<Self, Error> {
        if p.len() != PAYLOAD_BYTES { return Err(Error::Length); }
        let xid = u32_at(p, 0)?;
        if xid == 0 { return Err(Error::Payload); }
        let rect = Rect::decode_window(&p[8..])?;
        match u32_at(p, 4)? {
            STATE_PLACE => Ok(Self::Place { xid, rect }),
            STATE_DETACH if rect == (Rect { x: 0, y: 0, width: 0, height: 0 }) => Ok(Self::Detach { xid }),
            _ => Err(Error::Payload),
        }
    }
}
