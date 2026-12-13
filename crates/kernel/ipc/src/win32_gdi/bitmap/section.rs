//! DIB section pixel storage: a window of one section run that GDI draws into
//! and the creating process maps, so both see the same bytes; 31fk§4. A DIB
//! created over a caller section is a window of that section's own run.
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
pub use crate::section_run::{section_plan, SectionRun, SECTION_PAGE_BYTES};

/// The address range the creating process maps one section at.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SectionView { pub va: u64, pub len: u64 }

/// Pixel bytes of one DIB section: `len` bytes from byte `off` of a run,
/// the one user mapping of the pages that window spans, and the caller's
/// section handle when the run is that section's.
pub struct SectionBits { run: Arc<SectionRun>, off: usize, len: usize, view: Option<SectionView>, handle: u64 }

impl SectionBits {
    /// Zeroed storage for `len` bytes in a run of its own. # C: O(pages)
    pub fn alloc(len: usize) -> Option<Self> {
        if len == 0 { return None; }
        Some(Self { run: SectionRun::alloc(len)?, off: 0, len, view: None, handle: 0 })
    }
    /// `len` bytes from byte `off` of the run of the section the caller names
    /// by `handle`; none when the window leaves the run. # C: O(1)
    pub fn over(run: Arc<SectionRun>, handle: u64, off: usize, len: usize) -> Option<Self> {
        if len == 0 || off.checked_add(len)? > run.len() { return None; }
        Some(Self { run, off, len, view: None, handle })
    }
    /// The caller's section handle and the window's byte offset in it; zero
    /// for storage the object allocated itself. # C: O(1)
    pub fn origin(&self) -> (u64, u32) {
        if self.handle == 0 { return (0, 0); }
        (self.handle, u32::try_from(self.off).unwrap_or(u32::MAX))
    }
    /// Page addresses the window spans, in mapping order. # C: O(pages)
    pub fn pages(&self) -> Option<Arc<[u64]>> {
        let all = self.run.pages();
        let (first, end) = (self.off / SECTION_PAGE_BYTES, (self.off + self.len).div_ceil(SECTION_PAGE_BYTES));
        if first == 0 && end == all.len() { return Some(all); }
        let mut list = Vec::new();
        list.try_reserve_exact(end - first).ok()?;
        list.extend_from_slice(all.get(first..end)?);
        Some(Arc::from(list))
    }
    /// Bytes a user mapping of every spanned page covers. # C: O(1)
    pub fn map_len(&self) -> u64 {
        let pages = (self.off + self.len).div_ceil(SECTION_PAGE_BYTES) - self.off / SECTION_PAGE_BYTES;
        (pages * SECTION_PAGE_BYTES) as u64
    }
    /// Byte the window starts at inside its first mapped page. # C: O(1)
    pub fn page_offset(&self) -> u64 { (self.off % SECTION_PAGE_BYTES) as u64 }
    /// Where the creating process maps the pages, once it does. # C: O(1)
    pub fn view(&self) -> Option<SectionView> { self.view }
    /// Address of the first pixel byte in the process: the view plus the
    /// window's in-page offset; zero until mapped. # C: O(1)
    pub fn user_bits(&self) -> u64 { self.view.map_or(0, |view| view.va + self.page_offset()) }
    /// Record the one user mapping; a second is refused. # C: O(1)
    pub fn set_view(&mut self, view: SectionView) -> bool {
        if self.view.is_some() { return false; }
        self.view = Some(view);
        true
    }
}

impl Deref for SectionBits {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: SectionRun::base names a live contiguous run of run.len() >= off + len bytes kept alive by self.run (checked at construction).
        unsafe { core::slice::from_raw_parts(self.run.base().add(self.off), self.len) }
    }
}

impl DerefMut for SectionBits {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: SectionRun::base names a live run of at least off + len bytes kept alive by self.run; the bytes are shared memory the process also maps, as in the reference.
        unsafe { core::slice::from_raw_parts_mut(self.run.base().add(self.off), self.len) }
    }
}

/// Storage of one bitmap object: a device-dependent bitmap keeps its bits on
/// the kernel heap, a DIB section in a mappable run.
pub enum Storage { Heap(Vec<u8>), Section(SectionBits), Caller(super::CallerPixels) }

impl Storage {
    /// The section this storage is, if any. # C: O(1)
    pub fn section(&self) -> Option<&SectionBits> { match self { Self::Section(bits) => Some(bits), Self::Heap(_) | Self::Caller(_) => None } }
    /// # C: O(1)
    pub fn section_mut(&mut self) -> Option<&mut SectionBits> { match self { Self::Section(bits) => Some(bits), Self::Heap(_) | Self::Caller(_) => None } }
}

impl Deref for Storage {
    type Target = [u8];
    fn deref(&self) -> &[u8] { match self { Self::Heap(bits) => bits, Self::Section(bits) => bits, Self::Caller(bits) => bits } }
}

impl DerefMut for Storage {
    fn deref_mut(&mut self) -> &mut [u8] { match self { Self::Heap(bits) => bits, Self::Section(bits) => bits, Self::Caller(bits) => bits } }
}

impl core::fmt::Debug for Storage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Caller(bits) => write!(f, "Caller({})", bits.len()),
            Self::Heap(bits) => write!(f, "Heap({})", bits.len()),
            Self::Section(bits) => write!(f, "Section({}, {:?})", bits.len, bits.view),
        }
    }
}

impl PartialEq for Storage {
    fn eq(&self, other: &Self) -> bool { **self == **other }
}
impl Eq for Storage {}

#[cfg(test)]
#[path = "../tests/bitmap_section.rs"]
mod tests;
