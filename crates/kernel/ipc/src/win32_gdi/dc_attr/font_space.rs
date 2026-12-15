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
            if xform.m12 != 0.0 || xform.m21 != 0.0 || xform.m11.abs() != xform.m22.abs() { return None; }
            f64::from(xform.m11).abs()
        } else {
            f64::from(xform.m22).abs()
        };
        Some(FontSpace { device, logical_x: f64::from(self.vport_to_world.m11).abs() })
    }
}

impl DcAttr {
    /// Convert drawing coordinates once while preserving logical current position.
    /// The native callback receives a device-sized font. # C: O(1)
    pub fn map_text_run(&self, mut run: syscall::nt_native_gdi::TextRequest)
        -> Option<(syscall::nt_native_gdi::TextRequest, FontSpace)> {
        use syscall::nt_native_gdi::{CLIPPED, OPAQUE};
        let map = crate::win32_gdi::RasterMap::new(*self, None)?;
        let space = if run.count == 0 { FontSpace::IDENTITY } else { self.font_space()? };
        if run.count != 0 {
            (run.x, run.y) = map.point(run.x, run.y)?;
            run.height = space.to_device(run.height)?;
            run.width = space.to_device(run.width)?;
            run.break_extra = space.to_device(run.break_extra)?;
            run.break_rem = space.to_device(run.break_rem)?;
        }
        if run.has_rect != 0 && run.flags & (OPAQUE | CLIPPED) != 0 {
            let [left, top, right, bottom] = run.rect;
            let (x, y) = map.point(left, top)?;
            let (x2, y2) = map.point(right, bottom)?;
            let shift = i32::from(self.page.layout & super::LAYOUT_RTL != 0);
            run.rect = [x.min(x2).checked_add(shift)?, y.min(y2), x.max(x2).checked_add(shift)?, y.max(y2)];
        }
        Some((run, space))
    }

    /// Scale cumulative displacements before differencing to avoid rounding
    /// every fractional inter-glyph advance independently. # C: O(N_units)
    pub fn map_text_advances(&self, bytes: &mut [u8], paired: bool) -> Option<()> {
        let axes = [self.world_to_vport.m11.abs(), self.world_to_vport.m22.abs()];
        let mut logical = [0i64; 2];
        let mut device = [0i32; 2];
        for (index, word) in bytes.chunks_exact_mut(4).enumerate() {
            let axis = if paired { index % 2 } else { 0 };
            logical[axis] = logical[axis].checked_add(i64::from(i32::from_le_bytes(word.try_into().ok()?)))?;
            let scaled = logical[axis] as f64 * f64::from(axes[axis]);
            if !scaled.is_finite() || scaled < f64::from(i32::MIN) || scaled > f64::from(i32::MAX) { return None; }
            let next = crate::win32_gdi::gdi_round(scaled);
            word.copy_from_slice(&next.checked_sub(device[axis])?.to_le_bytes());
            device[axis] = next;
        }
        Some(())
    }
}

#[cfg(test)]
#[path = "tests/font_space.rs"]
mod tests;
