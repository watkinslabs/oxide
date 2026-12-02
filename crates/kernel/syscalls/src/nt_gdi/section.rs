//! DIB section user mappings: publish a section's pixel run into the creating
//! process and unmap it when the object is freed. Mapping runs outside the
//! owner lock; the owner keeps the pages, their reference and the view.
use super::*;
use ipc::win32_gdi::SectionView;
use pmm::mmap_flags::{MAP_SHARED, PROT_READ, PROT_WRITE};
use syscall::nt_native_loader::STATUS_NO_MEMORY;

/// Map one DIB section into the calling process, as the reference keeps the
/// bits in the caller's own memory: GDI draws into the same frames the process
/// reads and writes, so no flush or copy separates them. The pages map as a
/// refcounted kernel page run, never a device range, so a freed object cannot
/// free a page the process still maps. Answers the bits address; zero for a
/// bitmap that is no section. # C: O(processes + bitmaps + pages)
pub(crate) fn publish_section_view_current(handle: u32) -> Result<u64, u64> {
    let Some((pages, len)) = with_gdi(|state| Ok(state.unmapped_section(handle)))? else {
        return with_gdi(|state| Ok(state.bitmap(handle)?.user_bits()));
    };
    let va = pmm::user_as::glue_mmap(0, len, PROT_READ | PROT_WRITE, MAP_SHARED, -1, 0, None, None, None, Some(pages),
        vmm::VmaProt::READ | vmm::VmaProt::WRITE, vmm::VmaFlags::empty()).map_err(|_| STATUS_NO_MEMORY)?;
    match with_gdi(|state| state.set_section_view(handle, SectionView { va, len })) {
        Ok(va) => Ok(va),
        // Another thread published the view first, or the object is gone:
        // this mapping is the loser and goes away.
        Err(error) => {
            let _ = pmm::user_as::glue_munmap(va, len);
            match with_gdi(|state| Ok(state.bitmap(handle)?.user_bits())) { Ok(bits) if bits != 0 => Ok(bits), _ => Err(error) }
        }
    }
}

/// Unmap the views of sections the owner freed, outside its lock. The run's
/// pages die once the last mapping reference goes. # C: O(processes + views)
pub(crate) fn reap_section_views_current() {
    let Ok(views) = with_gdi(|state| Ok(state.take_retired_views())) else { return; };
    for view in views { let _ = pmm::user_as::glue_munmap(view.va, view.len); }
}
