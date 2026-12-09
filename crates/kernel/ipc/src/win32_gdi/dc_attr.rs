//! Device-context attribute block: mapping state, transforms and bounds; 31fk§8.
//!
//! Module manifest:
//! - `mapping`: mapping modes, window/viewport extents, isotropic correction.
//! - `world`: world transform modification and coordinate-space queries.
//! - `bounds`: accumulated drawing bounds and their enable state.
//! - `page`: the client-visible fields the DC_ATTR record owns.
//! - `font_space`: the device space a selected font realizes in.

use super::{Rect, Xform};

#[path = "dc_attr/mapping.rs"]
mod mapping;
#[path = "dc_attr/world.rs"]
mod world;
#[path = "dc_attr/bounds.rs"]
mod bounds;
#[path = "dc_attr/page.rs"]
mod page;
#[path = "dc_attr/font_space.rs"]
mod font_space;
pub use font_space::FontSpace;
pub use page::{PageAttr, R2_COPYPEN, R2_LAST};
pub use bounds::{add_bounds_rect, empty_bounds, rect_is_empty};
pub use world::{MWT_IDENTITY, MWT_LEFTMULTIPLY, MWT_RIGHTMULTIPLY, MWT_SET,
    XFORM_WORLD_TO_PAGE, XFORM_PAGE_TO_DEVICE, XFORM_WORLD_TO_DEVICE, XFORM_DEVICE_TO_WORLD,
    LP_TO_DP, DP_TO_LP};
pub use mapping::{MM_TEXT, MM_LOMETRIC, MM_HIMETRIC, MM_LOENGLISH, MM_HIENGLISH, MM_TWIPS,
    MM_ISOTROPIC, MM_ANISOTROPIC, DeviceGeometry};

/// Right-to-left layout; the only layout bit that changes the page transform.
pub const LAYOUT_RTL: u32 = 0x0000_0001;
/// Compatible graphics mode: the world transform may not be set outright.
pub const GM_COMPATIBLE: u32 = 1;
/// Advanced graphics mode admits an arbitrary world transform.
pub const GM_ADVANCED: u32 = 2;
/// Default arc sweep direction.
pub const AD_COUNTERCLOCKWISE: u32 = 1;
/// Clockwise arc sweep.
pub const AD_CLOCKWISE: u32 = 2;
/// Default miter limit for a freshly initialised device context.
pub const DEFAULT_MITER_LIMIT: f32 = 10.0;

/// One device context's attributes: the client-visible fields (`page`) and
/// the kernel-only state derived from or beside them. Selected objects live
/// in the device context itself.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DcAttr {
    /// The client-visible fields: imported from the client's record before
    /// each operation on a projected context, the store of an unprojected one.
    pub page: PageAttr,
    pub vis_rect: Rect,
    pub world_to_wnd: Xform,
    pub world_to_vport: Xform,
    pub vport_to_world: Xform,
    pub vport_to_world_valid: bool,
    pub bounds: Rect,
    pub bounds_enabled: bool,
    pub pixel_format: i32,
}

impl Default for DcAttr { fn default() -> Self { Self::new() } }

impl DcAttr {
    /// The attribute block a newly created device context starts from. # C: O(1)
    pub fn new() -> Self {
        DcAttr {
            page: PageAttr::new(),
            vis_rect: Rect { left: 0, top: 0, right: 0, bottom: 0 },
            world_to_wnd: Xform::IDENTITY, world_to_vport: Xform::IDENTITY,
            vport_to_world: Xform::IDENTITY, vport_to_world_valid: true,
            bounds: empty_bounds(), bounds_enabled: false, pixel_format: 0,
        }
    }

    /// Reset to initial state without disturbing the visible rectangle, which
    /// belongs to the surface rather than to the attribute block. # C: O(1)
    pub fn reset(&mut self) {
        let vis_rect = self.vis_rect;
        let pixel_format = self.pixel_format;
        *self = DcAttr { vis_rect, pixel_format, ..DcAttr::new() };
    }

    /// Publish a new surface extent as the visible rectangle and rebuild the
    /// transforms that depend on it. # C: O(1)
    pub fn set_vis_rect(&mut self, width: i32, height: i32) {
        self.vis_rect = Rect { left: 0, top: 0, right: width, bottom: height };
        self.update_xforms();
    }
}

#[cfg(test)]
#[path = "dc_attr/tests/state.rs"]
mod tests;
