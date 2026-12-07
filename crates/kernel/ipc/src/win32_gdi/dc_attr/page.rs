//! The client-visible attribute fields of one device context (`31fk§8`).
//!
//! These fields live in the DC_ATTR record the client reads and writes
//! directly: a context projected into a process's client table has that
//! record as their one store, and every kernel operation reading or changing
//! them imports the record first and writes back what it changed. A context
//! with no projection keeps them here. Kernel-only state — the derived
//! transforms, the bounds accumulator, the visible rectangle — is never part
//! of the record.
use crate::win32_gdi::{Point, Size};
use syscall::nt_gdi_client::{dc, DC_ATTR_SIZE};

/// Default raster operation: the pen colour replaces the destination.
pub const R2_COPYPEN: u32 = 13;
/// Highest binary raster operation.
pub const R2_LAST: u32 = 16;

/// The client-owned attribute fields kernel operations consume.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PageAttr {
    pub map_mode: u32,
    pub graphics_mode: u32,
    pub layout: u32,
    pub arc_direction: u32,
    pub rop_mode: u32,
    pub miter_limit: f32,
    pub wnd_org: Point,
    pub wnd_ext: Size,
    pub vport_org: Point,
    pub vport_ext: Size,
    pub virtual_res: Size,
    pub virtual_size: Size,
    pub save_level: u32,
}

impl Default for PageAttr { fn default() -> Self { Self::new() } }

impl PageAttr {
    /// The fields a newly created device context starts from. # C: O(1)
    pub const fn new() -> Self {
        Self { map_mode: super::MM_TEXT, graphics_mode: super::GM_COMPATIBLE, layout: 0,
            arc_direction: super::AD_COUNTERCLOCKWISE, rop_mode: R2_COPYPEN, miter_limit: super::DEFAULT_MITER_LIMIT,
            wnd_org: Point { x: 0, y: 0 }, wnd_ext: Size { cx: 1, cy: 1 },
            vport_org: Point { x: 0, y: 0 }, vport_ext: Size { cx: 1, cy: 1 },
            virtual_res: Size { cx: 0, cy: 0 }, virtual_size: Size { cx: 0, cy: 0 }, save_level: 0 }
    }

    /// Read the fields from one complete DC_ATTR record. # C: O(1)
    pub fn decode(bytes: &[u8; DC_ATTR_SIZE]) -> Self {
        let dword = |at: usize| u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
        let long = |at: usize| dword(at) as i32;
        let word = |at: usize| u32::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
        Self { map_mode: dword(dc::MAP_MODE), graphics_mode: dword(dc::GRAPHICS_MODE), layout: dword(dc::LAYOUT),
            arc_direction: dword(dc::ARC_DIRECTION), rop_mode: word(dc::ROP_MODE), miter_limit: f32::from_bits(dword(dc::MITER_LIMIT)),
            wnd_org: Point { x: long(dc::WND_ORG), y: long(dc::WND_ORG + 4) },
            wnd_ext: Size { cx: long(dc::WND_EXT), cy: long(dc::WND_EXT + 4) },
            vport_org: Point { x: long(dc::VPORT_ORG), y: long(dc::VPORT_ORG + 4) },
            vport_ext: Size { cx: long(dc::VPORT_EXT), cy: long(dc::VPORT_EXT + 4) },
            virtual_res: Size { cx: long(dc::VIRTUAL_RES), cy: long(dc::VIRTUAL_RES + 4) },
            virtual_size: Size { cx: long(dc::VIRTUAL_SIZE), cy: long(dc::VIRTUAL_SIZE + 4) },
            save_level: dword(dc::SAVE_LEVEL) }
    }

    /// Every field whose value differs from `before`, as (record offset,
    /// little-endian bytes): what a write-back stores, leaving every field
    /// the operation did not change to the client. # C: O(1)
    pub fn changes(&self, before: &Self) -> alloc::vec::Vec<(usize, alloc::vec::Vec<u8>)> {
        let mut out = alloc::vec::Vec::new();
        let mut dword = |at: usize, now: u32, was: u32| if now != was { out.push((at, now.to_le_bytes().to_vec())); };
        dword(dc::MAP_MODE, self.map_mode, before.map_mode);
        dword(dc::GRAPHICS_MODE, self.graphics_mode, before.graphics_mode);
        dword(dc::LAYOUT, self.layout, before.layout);
        dword(dc::ARC_DIRECTION, self.arc_direction, before.arc_direction);
        dword(dc::MITER_LIMIT, self.miter_limit.to_bits(), before.miter_limit.to_bits());
        dword(dc::SAVE_LEVEL, self.save_level, before.save_level);
        for (at, now, was) in [(dc::WND_ORG, (self.wnd_org.x, self.wnd_org.y), (before.wnd_org.x, before.wnd_org.y)),
            (dc::WND_EXT, (self.wnd_ext.cx, self.wnd_ext.cy), (before.wnd_ext.cx, before.wnd_ext.cy)),
            (dc::VPORT_ORG, (self.vport_org.x, self.vport_org.y), (before.vport_org.x, before.vport_org.y)),
            (dc::VPORT_EXT, (self.vport_ext.cx, self.vport_ext.cy), (before.vport_ext.cx, before.vport_ext.cy)),
            (dc::VIRTUAL_RES, (self.virtual_res.cx, self.virtual_res.cy), (before.virtual_res.cx, before.virtual_res.cy)),
            (dc::VIRTUAL_SIZE, (self.virtual_size.cx, self.virtual_size.cy), (before.virtual_size.cx, before.virtual_size.cy))] {
            dword(at, now.0 as u32, was.0 as u32);
            dword(at + 4, now.1 as u32, was.1 as u32);
        }
        if self.rop_mode != before.rop_mode { out.push((dc::ROP_MODE, (self.rop_mode as u16).to_le_bytes().to_vec())); }
        out
    }

    /// Store every field into one record, as publication does. # C: O(1)
    pub fn encode_into(&self, bytes: &mut [u8; DC_ATTR_SIZE]) {
        let zero = Self { map_mode: !self.map_mode, graphics_mode: !self.graphics_mode, layout: !self.layout,
            arc_direction: !self.arc_direction, rop_mode: !self.rop_mode, miter_limit: f32::from_bits(!self.miter_limit.to_bits()),
            wnd_org: Point { x: !self.wnd_org.x, y: !self.wnd_org.y }, wnd_ext: Size { cx: !self.wnd_ext.cx, cy: !self.wnd_ext.cy },
            vport_org: Point { x: !self.vport_org.x, y: !self.vport_org.y }, vport_ext: Size { cx: !self.vport_ext.cx, cy: !self.vport_ext.cy },
            virtual_res: Size { cx: !self.virtual_res.cx, cy: !self.virtual_res.cy }, virtual_size: Size { cx: !self.virtual_size.cx, cy: !self.virtual_size.cy },
            save_level: !self.save_level };
        for (at, value) in self.changes(&zero) { bytes[at..at + value.len()].copy_from_slice(&value); }
    }

    /// Whether the page transform these fields imply is a pure translation:
    /// unit extents, left-to-right. # C: O(1)
    pub fn is_translation(&self) -> bool {
        self.wnd_ext == self.vport_ext && self.layout & super::LAYOUT_RTL == 0
    }
}

#[cfg(test)]
#[path = "tests/page.rs"]
mod tests;
