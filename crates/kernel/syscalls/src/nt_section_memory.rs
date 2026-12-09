//! Pagefile-backed section memory: the shared run a section owns, the run a
//! DIB over the section draws into, and the backing each view maps. Every
//! view of one such section maps the section's own pages, so views share one
//! store; a file view maps its file and an image view keeps its own backing. Ungated so
//! the view decision is hosted-tested.
use alloc::sync::Arc;
use ipc::section_run::SectionRun;
use sched::nt_object::{NtHandle, NtHandleTable, NtSection, SectionMemory};

/// Zeroed shared pages covering `size` bytes. # C: O(pages)
pub(crate) fn alloc(size: usize) -> Option<SectionMemory> {
    let run = SectionRun::alloc(size)?;
    Some(SectionMemory::new(run.pages(), run))
}

/// The run behind a pagefile-backed section; none for a file or image section. # C: O(1)
pub(crate) fn run(section: &NtSection) -> Option<Arc<SectionRun>> {
    section.memory()?.owner().downcast::<SectionRun>().ok()
}

/// What one view at byte `off` of `section` maps.
pub(crate) enum ViewSource {
    /// A file view maps its file with the sharing given.
    File(vfs::FileRef, vmm::VmaFlags),
    /// The backing and sharing of every other view.
    Mapped(vmm::VmaBacking, vmm::VmaFlags),
}

/// Every view of a section is shared with the section's store, so a write
/// through one view is what every other view and every read of the file
/// sees; a write-copy view is private, so its first write to a page copies
/// it. # C: O(1)
pub(crate) fn view_sharing(write_copy: bool) -> vmm::VmaFlags {
    if write_copy { vmm::VmaFlags::PRIVATE } else { vmm::VmaFlags::SHARED }
}

/// A pagefile-backed view maps the section's own pages, so every view and
/// every DIB over the section is one store; a file view maps its file, so
/// its writes reach the file. Both take `view_sharing`. None for a section
/// with neither. # C: O(1)
pub(crate) fn view_source(section: &NtSection, off: u64, write_copy: bool) -> Option<ViewSource> {
    let sharing = view_sharing(write_copy);
    if let Some(memory) = section.memory() {
        return Some(ViewSource::Mapped(vmm::VmaBacking::KernelPages { pages: memory.pages(), off: off as usize }, sharing));
    }
    section.file().map(|file| ViewSource::File(file, sharing))
}

/// The run a DIB over the caller's section `handle` draws into. The handle
/// must admit the read-write view the reference maps for the bits, of a
/// section whose views may be written; anything else creates no DIB.
/// # C: O(handles)
pub(crate) fn dib_run(table: &NtHandleTable, handle: u64) -> Option<Arc<SectionRun>> {
    let handle = NtHandle::from_raw(u32::try_from(handle).ok()?);
    let object = table.get(handle, crate::nt_section_image::SECTION_MAP_WRITE)?;
    let section = object.section()?;
    if !section.protection().contains(vmm::VmaProt::WRITE) { return None; }
    run(&section)
}

#[cfg(test)]
#[path = "tests/nt_section_memory.rs"]
mod tests;
