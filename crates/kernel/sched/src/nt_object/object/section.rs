//! NT section objects: pagefile-backed memory every view shares, a retained
//! file, or one parsed image.
use alloc::sync::Arc;
use core::any::Any;
use super::NtFileShare;

/// Pages of a pagefile-backed section. Every view maps these pages, so views
/// of one section see one store; `owner` holds the frames and lets the
/// subsystem that allocated them reach them again (a DIB drawn over the
/// section).
#[derive(Clone)]
pub struct SectionMemory { pages: Arc<[u64]>, owner: Arc<dyn Any + Send + Sync> }

impl SectionMemory {
    /// # C: O(1)
    pub fn new(pages: Arc<[u64]>, owner: Arc<dyn Any + Send + Sync>) -> Self { Self { pages, owner } }
    /// Page addresses in section order. # C: O(1)
    pub fn pages(&self) -> Arc<[u64]> { Arc::clone(&self.pages) }
    /// The frame owner the allocator handed in. # C: O(1)
    pub fn owner(&self) -> Arc<dyn Any + Send + Sync> { Arc::clone(&self.owner) }
}

/// One section object. A pagefile-backed section owns shared pages; a file
/// section retains its open description; an image section carries the
/// image's layout and the file whose pages its views map.
pub struct NtSection {
    memory: Option<SectionMemory>,
    size: usize,
    protection: vmm::VmaProt,
    file: Option<vfs::FileRef>,
    flags: u32,
    image: Option<Arc<pe::ImageSection>>,
    /// The file an image's bytes are (a runtime-marked file lays out another
    /// file): every view maps its pages.
    image_pages: Option<Arc<dyn vmm::FileBacking>>,
    /// The image file's mapping record (its shared map address). The section
    /// and every view of it hold it (`view_file`).
    image_map: Option<Arc<super::super::image_map::NtImageMap>>,
    /// The mapping share claim on the file. The section and every view of
    /// it hold it (`view_file`), so it lives until the last of them goes.
    file_share: Option<Arc<NtFileShare>>,
    /// An image laid out from another file (a runtime module for a marked
    /// file): the image claim on that file, which views hold in place of
    /// `file_share`, so the marked file is free once the section closes.
    pages_share: Option<Arc<NtFileShare>>,
}
impl NtSection {
    /// Construct a pagefile-backed section over `memory`. # C: O(1)
    pub fn new(size: usize, memory: SectionMemory) -> Option<Arc<Self>> {
        Self::new_with_flags(size, 0, memory)
    }
    /// Construct a pagefile-backed section with protocol-visible flags. # C: O(1)
    pub fn new_with_flags(size: usize, flags: u32, memory: SectionMemory) -> Option<Arc<Self>> {
        Self::new_with_protection(size, flags, vmm::VmaProt::READ | vmm::VmaProt::WRITE | vmm::VmaProt::EXEC, memory)
    }
    /// Construct a pagefile-backed section with maximum view protection; the
    /// pages must cover the whole extent. # C: O(1)
    pub fn new_with_protection(size: usize, flags: u32, protection: vmm::VmaProt, memory: SectionMemory) -> Option<Arc<Self>> {
        if memory.pages.len().checked_mul(hal::PAGE_SIZE_BYTES as usize)? < size { return None; }
        Some(Arc::new(Self { memory: Some(memory), size, protection, file: None, flags, image: None, image_pages: None, image_map: None, file_share: None, pages_share: None }))
    }
    /// Construct a file-backed section retaining the VFS open description. # C: O(1)
    pub fn from_file(file: vfs::FileRef, size: usize) -> Arc<Self> {
        Self::from_file_with_flags(file, size, 0)
    }
    /// Construct file-backed section backing with protocol-visible flags. # C: O(1)
    pub fn from_file_with_flags(file: vfs::FileRef, size: usize, flags: u32) -> Arc<Self> {
        Self::from_file_with_protection(file, size, flags, vmm::VmaProt::READ | vmm::VmaProt::WRITE | vmm::VmaProt::EXEC)
    }
    /// Construct file-backed section backing with maximum view protection. # C: O(1)
    pub fn from_file_with_protection(file: vfs::FileRef, size: usize, flags: u32, protection: vmm::VmaProt) -> Arc<Self> {
        Arc::new(Self { memory: None, size, protection, file: Some(file), flags, image: None, image_pages: None, image_map: None, file_share: None, pages_share: None })
    }
    /// Construct a file-backed section retaining its mapping share claim. # C: O(1)
    pub fn from_file_with_share(file: vfs::FileRef, size: usize, flags: u32, file_share: Arc<NtFileShare>) -> Arc<Self> {
        Self::from_file_with_share_and_protection(file, size, flags, vmm::VmaProt::READ | vmm::VmaProt::WRITE | vmm::VmaProt::EXEC, file_share)
    }
    /// Construct file-backed section backing with sharing and maximum protection. # C: O(1)
    pub fn from_file_with_share_and_protection(file: vfs::FileRef, size: usize, flags: u32, protection: vmm::VmaProt, file_share: Arc<NtFileShare>) -> Arc<Self> {
        Arc::new(Self { memory: None, size, protection, file: Some(file), flags, image: None, image_pages: None, image_map: None, file_share: Some(file_share), pages_share: None })
    }
    /// Construct an image-attributed section over one parsed image whose
    /// bytes are `pages`. The extent is SizeOfImage; `file` is the
    /// description the section was created over, for identity and sharing;
    /// `pages_share`, the image claim on `pages`' file when that is another
    /// file. # C: O(1)
    pub fn from_image(image: Arc<pe::ImageSection>, file: vfs::FileRef, pages: Arc<dyn vmm::FileBacking>, flags: u32,
        file_share: Option<Arc<NtFileShare>>, pages_share: Option<Arc<NtFileShare>>) -> Arc<Self> {
        let size = image.size();
        let protection = IMAGE_VIEW_PROTECTION;
        let image_map = Some(super::super::image_map::NtImageMap::for_image(pages.object_id()));
        Arc::new(Self { memory: None, size, protection, file: Some(file), flags, image: Some(image), image_pages: Some(pages), image_map, file_share, pages_share })
    }
    /// Return the image record when this section carries the image attribute. # C: O(1)
    pub fn image(&self) -> Option<Arc<pe::ImageSection>> { self.image.clone() }
    /// The file an image section's views map; none for every other kind. # C: O(1)
    pub fn image_pages(&self) -> Option<Arc<dyn vmm::FileBacking>> { self.image_pages.clone() }
    /// The shared pages of a pagefile-backed section. # C: O(1)
    pub fn memory(&self) -> Option<&SectionMemory> { self.memory.as_ref() }
    /// Return the section extent. # C: O(1)
    pub fn size(&self) -> usize { self.size }
    /// Return the maximum protection permitted for views. # C: O(1)
    pub fn protection(&self) -> vmm::VmaProt { self.protection }
    /// Return the retained file description, if this is file-backed. # C: O(1)
    pub fn file(&self) -> Option<vfs::FileRef> { self.file.clone() }
    /// Return protocol-visible mapping flags. # C: O(1)
    pub fn flags(&self) -> u32 { self.flags }
    /// What a view of this section retains as its mapped file: the
    /// section's mapping share claim, so a view keeps the file's mapping
    /// sharing in force after the section's last handle closes (for an
    /// image laid out from another file, the claim on that file); for a
    /// pagefile-backed section, the owner of its pages, so a view keeps the
    /// store it maps alive after the section closes (a mapping pins the
    /// shared-memory object it maps). # C: O(1)
    pub fn view_file(&self) -> Option<vmm::VmaFileRef> {
        match (&self.image_map, &self.memory) {
            (Some(map), _) => Some(super::super::image_map::view_file(
                self.pages_share.clone().or_else(|| self.file_share.clone()).map(vmm::VmaFileRef::shared), map)),
            (None, Some(memory)) => Some(vmm::VmaFileRef::shared(Arc::new(memory.owner()))),
            (None, None) => self.file_share.clone().map(vmm::VmaFileRef::shared),
        }
    }
    /// An image section's mapping record. # C: O(1)
    pub fn image_map(&self) -> Option<Arc<super::super::image_map::NtImageMap>> { self.image_map.clone() }
}
/// Widest view protection an image section admits: execute, read and write
/// (write-copy) whatever its spans ask. A view request selects only the handle
/// access it needs; every page of the view takes its own span's protection
/// (`map_view`), so a data-only image (forwarder module, no code) still maps
/// under the execute-read request a loader makes for every module.
const IMAGE_VIEW_PROTECTION: vmm::VmaProt = vmm::VmaProt::READ.union(vmm::VmaProt::WRITE).union(vmm::VmaProt::EXEC);
