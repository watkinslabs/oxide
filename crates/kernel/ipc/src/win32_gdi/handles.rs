//! Canonical GDI handle identity. Client table entries project these identities.
use super::{DcKind, GdiError, GdiManager};

pub const FIRST_DYNAMIC_SLOT: u32 = 64;
pub const SLOT_LIMIT: u32 = 0x10000;
pub const SLOT_MASK: u32 = SLOT_LIMIT - 1;
pub const TYPE_DC: u32 = 0x010000;
/// Enhanced-metafile DC: base type DC, extended type 0x21.
pub const TYPE_ENHMETADC: u32 = 0x210000;
/// Memory DC: base type DC, extended type 0x41.
pub const TYPE_MEMDC: u32 = 0x410000;
/// Extended object type bits a handle carries.
pub const HANDLE_TYPE_MASK: u32 = 0x007f0000;
pub const TYPE_FONT: u32 = 0x0a0000;

impl GdiManager {
    pub(super) fn allocate(&mut self, kind: u32) -> Result<u32, GdiError> {
        if self.next >= SLOT_LIMIT { return Err(GdiError::HandleLimit); }
        let slot = self.next;
        self.next += 1;
        Ok(kind | slot)
    }

    /// What a live device context draws on, read from its handle's extended
    /// type: the handle identity is the one owner of the kind. # C: O(DCs)
    pub fn dc_kind(&self, dc: u32) -> Result<DcKind, GdiError> {
        if !self.dcs.iter().any(|(handle, _)| *handle == dc) { return Err(GdiError::NoSuchObject); }
        DcKind::of_handle(dc).ok_or(GdiError::NoSuchObject)
    }
}

impl DcKind {
    /// Extended handle type a context of this kind is allocated under. # C: O(1)
    pub const fn handle_type(self) -> u32 {
        match self { DcKind::Display => TYPE_DC, DcKind::Memory => TYPE_MEMDC, DcKind::EnhMetafile => TYPE_ENHMETADC }
    }
    /// Kind a DC handle's extended type names; `None` for any other object. # C: O(1)
    pub const fn of_handle(handle: u32) -> Option<DcKind> {
        match handle & HANDLE_TYPE_MASK {
            TYPE_DC => Some(DcKind::Display), TYPE_MEMDC => Some(DcKind::Memory),
            TYPE_ENHMETADC => Some(DcKind::EnhMetafile), _ => None,
        }
    }
}

#[cfg(test)]
#[path = "tests/handles.rs"]
mod tests;
