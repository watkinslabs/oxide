//! DIB section pixel storage: one run of refcounted frames that GDI draws into
//! and the creating process maps, so both see the same bytes; 31fk§4.
//! Module manifest: `section/kernel.rs` allocates the run from the frame
//! allocator and reaches it through the direct map; `section/hosted.rs` backs
//! the same contract with heap memory for hosted tests.
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};

#[cfg(target_os = "oxide-kernel")]
#[path = "section/kernel.rs"]
mod platform;
#[cfg(not(target_os = "oxide-kernel"))]
#[path = "section/hosted.rs"]
mod platform;

/// Bytes in one mapped page.
pub const SECTION_PAGE_BYTES: usize = hal::PAGE_SIZE_BYTES as usize;

/// Pages a section of `len` bytes spans and the buddy order of the run that
/// holds them; an empty section has no plan. # C: O(1)
pub fn section_plan(len: usize, page: usize) -> Option<(usize, u8)> {
    if len == 0 || page == 0 { return None; }
    let pages = len.checked_add(page - 1)? / page;
    let order = pages.checked_next_power_of_two()?.trailing_zeros();
    Some((pages, u8::try_from(order).ok()?))
}

/// The address range the creating process maps one section at.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SectionView { pub va: u64, pub len: u64 }

/// Pixel bytes of one DIB section and the page vector its user mapping
/// installs. The run holds one object reference per page; each user PTE holds
/// its own, so the bytes outlive the object until the last mapping is gone.
pub struct SectionBits { frames: platform::Frames, len: usize, view: Option<SectionView> }

impl SectionBits {
    /// Zeroed storage for `len` bytes. # C: O(pages)
    pub fn alloc(len: usize) -> Option<Self> {
        let (pages, order) = section_plan(len, SECTION_PAGE_BYTES)?;
        Some(Self { frames: platform::Frames::alloc(pages, order)?, len, view: None })
    }
    /// Page addresses in mapping order, one per mapped page. # C: O(1)
    pub fn pages(&self) -> Arc<[u64]> { self.frames.pages() }
    /// Bytes a user mapping of every page covers. # C: O(1)
    pub fn map_len(&self) -> u64 { (self.frames.pages().len() * SECTION_PAGE_BYTES) as u64 }
    /// Where the creating process maps the bytes, once it does. # C: O(1)
    pub fn view(&self) -> Option<SectionView> { self.view }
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
        // SAFETY: Frames::base names a live run of at least `pages * SECTION_PAGE_BYTES >= len` bytes owned by self.frames.
        unsafe { core::slice::from_raw_parts(self.frames.base(), self.len) }
    }
}

impl DerefMut for SectionBits {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: Frames::base names a live run of at least `len` bytes owned by self.frames; `&mut self` excludes other kernel borrows.
        unsafe { core::slice::from_raw_parts_mut(self.frames.base(), self.len) }
    }
}

/// Storage of one bitmap object: a device-dependent bitmap keeps its bits on
/// the kernel heap, a DIB section in a mappable run.
pub enum Storage { Heap(Vec<u8>), Section(SectionBits) }

impl Storage {
    /// The section this storage is, if any. # C: O(1)
    pub fn section(&self) -> Option<&SectionBits> { match self { Self::Section(bits) => Some(bits), Self::Heap(_) => None } }
    /// # C: O(1)
    pub fn section_mut(&mut self) -> Option<&mut SectionBits> { match self { Self::Section(bits) => Some(bits), Self::Heap(_) => None } }
}

impl Deref for Storage {
    type Target = [u8];
    fn deref(&self) -> &[u8] { match self { Self::Heap(bits) => bits, Self::Section(bits) => bits } }
}

impl DerefMut for Storage {
    fn deref_mut(&mut self) -> &mut [u8] { match self { Self::Heap(bits) => bits, Self::Section(bits) => bits } }
}

impl core::fmt::Debug for Storage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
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
