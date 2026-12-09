//! The device space a selected font realizes in, and the scale its device
//! answers return to logical units by.
use super::{DcAttr, GM_ADVANCED};

/// How a DC's transform reaches its font: the factor the logical height and
/// width grow by to device units, and the factor device widths shrink by
/// back to logical units (both magnitudes: a mirror changes no size).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FontSpace { pub device: f64, pub logical_x: f64 }

impl FontSpace {
    /// Logical sizes are device sizes.
    pub const IDENTITY: FontSpace = FontSpace { device: 1.0, logical_x: 1.0 };

    /// A logical font size in device units: the product truncated toward
    /// zero. # C: O(1)
    pub fn to_device(&self, value: i32) -> Option<i32> {
        let scaled = f64::from(value) * self.device;
        (scaled.is_finite() && scaled.abs() <= f64::from(i32::MAX)).then_some(scaled as i32)
    }

    /// A device width in logical units, rounded half up. # C: O(1)
    pub fn width_to_logical(&self, value: i32) -> i32 {
        crate::win32_gdi::gdi_round(f64::from(value) * self.logical_x)
    }
}

impl DcAttr {
    /// The font space of this context. Compatible mode scales the font by
    /// the vertical page scale; advanced mode by a uniform world-to-device
    /// scale. `None` for an advanced-mode transform that rotates, shears or
    /// scales the axes unequally, which glyph outlines would have to follow,
    /// and for a transform with no inverse. # C: O(1)
    pub fn font_space(&self) -> Option<FontSpace> {
        if !self.vport_to_world_valid { return None; }
        let xform = self.world_to_vport;
        let device = if self.page.graphics_mode == GM_ADVANCED {
            if xform.m12 != 0.0 || xform.m21 != 0.0 || xform.m11 != xform.m22 { return None; }
            f64::from(xform.m11).abs()
        } else {
            f64::from(xform.m22).abs()
        };
        Some(FontSpace { device, logical_x: f64::from(self.vport_to_world.m11).abs() })
    }
}

#[cfg(test)]
#[path = "tests/font_space.rs"]
mod tests;
