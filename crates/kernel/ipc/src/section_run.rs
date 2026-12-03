//! Pagefile-backed section memory: one zeroed run of refcounted frames that
//! every view of an anonymous NT section maps, and that a DIB created over the
//! section draws into, so all of them see the same bytes.
//! Module manifest: `section_run/kernel.rs` allocates the run from the frame
//! allocator and reaches it through the direct map; `section_run/hosted.rs`
//! backs the same contract with heap memory for hosted tests.
use alloc::sync::Arc;

#[cfg(target_os = "oxide-kernel")]
#[path = "section_run/kernel.rs"]
mod platform;
#[cfg(not(target_os = "oxide-kernel"))]
#[path = "section_run/hosted.rs"]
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

/// One section's frames. The run holds one object reference per page; each
/// user PTE holds its own, so the bytes outlive the run until the last
/// mapping is gone.
pub struct SectionRun { frames: platform::Frames, len: usize }

impl SectionRun {
    /// Zeroed storage covering `len` bytes, whole pages. # C: O(pages)
    pub fn alloc(len: usize) -> Option<Arc<Self>> {
        let (pages, order) = section_plan(len, SECTION_PAGE_BYTES)?;
        let frames = platform::Frames::alloc(pages, order)?;
        Some(Arc::new(Self { frames, len: pages * SECTION_PAGE_BYTES }))
    }
    /// Page addresses in mapping order, one per page. # C: O(1)
    pub fn pages(&self) -> Arc<[u64]> { self.frames.pages() }
    /// Bytes the run covers: whole pages. # C: O(1)
    pub fn len(&self) -> usize { self.len }
    /// Kernel address of the run's first byte; the run is contiguous there. # C: O(1)
    pub fn base(&self) -> *mut u8 { self.frames.base() }
}

impl core::fmt::Debug for SectionRun {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { write!(f, "SectionRun({})", self.len) }
}
