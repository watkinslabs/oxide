//! Canonical GDI handle identity. Client table entries project these identities.
use super::{DcKind, GdiError, GdiManager};
use alloc::vec::Vec;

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

/// Handle generation: bits 24..30, the high byte of the client entry's unique
/// word. Stays below bit 31 so a handle is a positive 32-bit value.
const GENERATION_SHIFT: u32 = 24;
const GENERATION_WRAP: u8 = 0x80;

/// Slot allocator: a freed slot is reused before an unused one, and every reuse
/// advances the slot's generation so a stale handle never names the new
/// object. Free-list capacity is reserved when a fresh slot is taken, so a
/// release never allocates. # Lk: GdiManager owner lock.
#[derive(Debug)]
pub(super) struct HandleSlots { pub(super) next: u32, free: Vec<u32>, unique: Vec<u16> }

impl HandleSlots {
    pub(super) const fn new() -> Self { Self { next: FIRST_DYNAMIC_SLOT, free: Vec::new(), unique: Vec::new() } }

    /// Identity for a new object of extended type `kind`. # C: O(1) amortized
    pub(super) fn allocate(&mut self, kind: u32) -> Result<u32, GdiError> {
        let slot = match self.free.pop() {
            Some(slot) => slot,
            None => {
                if self.next >= SLOT_LIMIT { return Err(GdiError::HandleLimit); }
                let fresh = (self.next - FIRST_DYNAMIC_SLOT + 1) as usize;
                self.free.try_reserve(fresh.saturating_sub(self.free.len())).map_err(|_| GdiError::HandleLimit)?;
                self.unique.try_reserve(fresh.saturating_sub(self.unique.len())).map_err(|_| GdiError::HandleLimit)?;
                self.unique.resize(fresh, 0);
                self.unique[fresh - 1] = ((kind & HANDLE_TYPE_MASK) >> 16) as u16;
                self.next += 1;
                return Ok((kind & HANDLE_TYPE_MASK) | (self.next - 1));
            }
        };
        let word = &mut self.unique[(slot - FIRST_DYNAMIC_SLOT) as usize];
        let mut generation = (*word >> 8) as u8 + 1;
        if generation == GENERATION_WRAP { generation = 1; }
        let handle = (kind & HANDLE_TYPE_MASK) | (u32::from(generation) << GENERATION_SHIFT) | slot;
        *word = (handle >> 16) as u16;
        Ok(handle)
    }

    /// Return a removed object's slot for reuse. Stock and never-allocated
    /// slots are ignored. # C: O(1)
    pub(super) fn release(&mut self, handle: u32) {
        let slot = handle & SLOT_MASK;
        if slot < FIRST_DYNAMIC_SLOT || slot >= self.next { return; }
        let Some(word) = self.unique.get_mut((slot - FIRST_DYNAMIC_SLOT) as usize) else { return; };
        if *word != (handle >> 16) as u16 || *word & 0xff == 0 { return; }
        *word &= 0xff00; // Keep the generation, remove the live type.
        self.free.push(slot);
    }
}

impl GdiManager {
    pub(super) fn allocate(&mut self, kind: u32) -> Result<u32, GdiError> { self.slots.allocate(kind) }

    /// For APIs admitting a 16-bit slot, expand it from the canonical owner.
    /// Full handles must match the current generation and type. # C: O(1)
    pub(super) fn resolve_gdi_handle(&self, handle: u32) -> Option<u32> {
        let slot = handle & SLOT_MASK;
        let full = if slot < FIRST_DYNAMIC_SLOT {
            super::stock_object(slot.checked_sub(super::stock::FIRST_STOCK_SLOT)?)?.handle
        } else {
            let word = *self.slots.unique.get((slot - FIRST_DYNAMIC_SLOT) as usize)?;
            if word & 0xff == 0 { return None; }
            (u32::from(word) << 16) | slot
        };
        (handle == slot || handle == full).then_some(full)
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
