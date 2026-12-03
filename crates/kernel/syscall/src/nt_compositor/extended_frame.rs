//! Extended-frame band of one top level: the part of its window surface the
//! display composes over frame material. Payload: u32 kind, then u32 left,
//! top, right, bottom insets of the band's inner edge from the surface edges.
//! Kind 0 is no band, 1 the inset band, 2 the whole surface; kinds 0 and 2
//! carry zero insets.
use super::{u32_at, Error, MAX_DIMENSION};
use alloc::vec::Vec;

pub const PAYLOAD_BYTES: usize = 20;
pub const KIND_NONE: u32 = 0;
pub const KIND_BAND: u32 = 1;
pub const KIND_WHOLE: u32 = 2;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExtendedFrame {
    /// No part of the surface is frame material.
    #[default]
    None,
    /// Pixels within these insets of the surface edges are.
    Band { left: u32, top: u32, right: u32, bottom: u32 },
    /// Every pixel is: the frame extends over the whole client.
    Whole,
}

impl ExtendedFrame {
    /// # C: O(1)
    pub fn encode(self) -> Vec<u8> {
        let (kind, insets) = match self {
            Self::None => (KIND_NONE, [0; 4]),
            Self::Band { left, top, right, bottom } => (KIND_BAND, [left, top, right, bottom]),
            Self::Whole => (KIND_WHOLE, [0; 4]),
        };
        let mut out = Vec::with_capacity(PAYLOAD_BYTES);
        out.extend_from_slice(&kind.to_le_bytes());
        for value in insets { out.extend_from_slice(&value.to_le_bytes()); }
        out
    }
    /// # C: O(1)
    pub fn decode(p: &[u8]) -> Result<Self, Error> {
        if p.len() != PAYLOAD_BYTES { return Err(Error::Length); }
        let insets = [u32_at(p, 4)?, u32_at(p, 8)?, u32_at(p, 12)?, u32_at(p, 16)?];
        if insets.iter().any(|v| *v > MAX_DIMENSION) { return Err(Error::Payload); }
        let [left, top, right, bottom] = insets;
        match u32_at(p, 0)? {
            KIND_NONE if insets == [0; 4] => Ok(Self::None),
            KIND_BAND => Ok(Self::Band { left, top, right, bottom }),
            KIND_WHOLE if insets == [0; 4] => Ok(Self::Whole),
            _ => Err(Error::Payload),
        }
    }
    /// Whether surface pixel (x, y) of a `width` x `height` surface lies in
    /// the band. # C: O(1)
    pub fn covers(self, x: u32, y: u32, width: u32, height: u32) -> bool {
        match self {
            Self::None => false,
            Self::Whole => x < width && y < height,
            Self::Band { left, top, right, bottom } => x < width && y < height
                && (x < left || y < top || x >= width.saturating_sub(right) || y >= height.saturating_sub(bottom)),
        }
    }
}
