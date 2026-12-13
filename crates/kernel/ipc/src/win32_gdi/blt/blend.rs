//! Alpha compositing and gradient inputs; 31fk§4.

/// The only blend operation Windows defines.
pub const AC_SRC_OVER: u8 = 0;
/// Source pixels carry premultiplied alpha in their high byte.
pub const AC_SRC_ALPHA: u8 = 1;
/// Gradient shapes, by the values the caller selects.
pub type GradientMode = u32;
pub const GRADIENT_FILL_RECT_H: GradientMode = 0;
pub const GRADIENT_FILL_RECT_V: GradientMode = 1;
pub const GRADIENT_FILL_TRIANGLE: GradientMode = 2;
const OPAQUE_ALPHA: u32 = 255;
/// Half of the divisor: channel divisions round to nearest.
const ROUND: u32 = 127;

/// The blend record a caller packs into one double word.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlendFunction { pub op: u8, pub flags: u8, pub source_constant_alpha: u8, pub alpha_format: u8 }

impl BlendFunction {
    /// Unpack the record from its double word, low byte first. # C: O(1)
    pub fn from_dword(value: u32) -> Self {
        Self { op: value as u8, flags: (value >> 8) as u8, source_constant_alpha: (value >> 16) as u8, alpha_format: (value >> 24) as u8 }
    }

    /// Source-over composite on A8R8G8B8 words, alpha byte included; a target
    /// without alpha storage drops the top byte when it stores the result.
    /// Per-pixel alpha takes a premultiplied source and scales it, alpha
    /// included, by the constant alpha first. Without it the constant alpha
    /// weights every channel; an `argb_source` blends its own alpha byte, any
    /// other source counts as opaque. Channel sums are not clamped: a source
    /// channel above its alpha carries into the next channel exactly as the
    /// packed word arithmetic does. # C: O(1)
    pub fn apply(&self, source: u32, destination: u32, argb_source: bool) -> u32 {
        let constant = u32::from(self.source_constant_alpha);
        if self.alpha_format & AC_SRC_ALPHA != 0 {
            let source = if constant == OPAQUE_ALPHA { source } else { scale(source, constant) };
            return over(destination, source);
        }
        let alpha_target = if argb_source { source >> 24 } else { OPAQUE_ALPHA };
        lerp(destination, source, constant) | (lerp_channel(destination >> 24, alpha_target, constant) << 24)
    }
}

/// `(src * alpha + dst * (255 - alpha) + 127) / 255` on one channel. # C: O(1)
fn lerp_channel(destination: u32, source: u32, alpha: u32) -> u32 {
    ((source & 0xff) * alpha + (destination & 0xff) * (OPAQUE_ALPHA - alpha) + ROUND) / OPAQUE_ALPHA
}

/// Constant-alpha mix of the three colour channels. # C: O(1)
fn lerp(destination: u32, source: u32, alpha: u32) -> u32 {
    [0, 8, 16].iter().fold(0, |out, shift| out | lerp_channel(destination >> shift, source >> shift, alpha) << shift)
}

/// Scale all four channels of a premultiplied word by one alpha. # C: O(1)
fn scale(source: u32, alpha: u32) -> u32 {
    [0, 8, 16, 24].iter().fold(0, |out, shift| out | (((source >> shift) & 0xff) * alpha + ROUND) / OPAQUE_ALPHA << shift)
}

/// Premultiplied source over destination: each channel adds the destination
/// attenuated by the source alpha, and the sums are packed without masking.
/// # C: O(1)
fn over(destination: u32, source: u32) -> u32 {
    let alpha = source >> 24;
    let channel = |shift: u32| ((source >> shift) & 0xff) + (((destination >> shift) & 0xff) * (OPAQUE_ALPHA - alpha) + ROUND) / OPAQUE_ALPHA;
    channel(0) | channel(8) << 8 | channel(16) << 16 | channel(24).wrapping_shl(24)
}

/// One gradient vertex: device position and sixteen-bit colour channels.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TriVertex { pub x: i32, pub y: i32, pub red: u16, pub green: u16, pub blue: u16, pub alpha: u16 }

#[cfg(test)]
#[path = "../tests/blt_blend.rs"]
mod tests;
