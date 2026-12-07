use super::NtFileInfo;
use vfs::types::FileType;

#[test]
fn wine_descriptor_metadata_preserves_open_options() {
    let info = NtFileInfo::for_type(FileType::Regular, 0x1234_5678);
    assert_eq!(info.fd_type, NtFileInfo::FD_TYPE_FILE);
    assert_eq!(info.cacheable, 1);
    assert_eq!(info.options, 0x1234_5678);
}

#[test]
fn wine_descriptor_metadata_classifies_non_files() {
    let cases = [
        (FileType::Directory, NtFileInfo::FD_TYPE_DIR, 1),
        (FileType::Socket, NtFileInfo::FD_TYPE_SOCKET, 0),
        (FileType::CharDev, NtFileInfo::FD_TYPE_CHAR, 0),
        (FileType::Fifo, NtFileInfo::FD_TYPE_CHAR, 0),
        (FileType::Symlink, NtFileInfo::FD_TYPE_CHAR, 0),
    ];
    for (file_type, fd_type, cacheable) in cases {
        let info = NtFileInfo::for_type(file_type, 0);
        assert_eq!((info.fd_type, info.cacheable), (fd_type, cacheable));
    }
}

/// A view keeps its section's mapping share claim: after the section goes,
/// an open asking for write without write sharing is still refused while a
/// view maps the file, and admitted once the last view unmaps.
#[test]
fn a_view_holds_the_section_mapping_claim_until_unmapped() {
    const FILE_WRITE_DATA: u32 = 0x2;
    const SHARE_READ: u32 = 0x1;
    const MAPPING_WRITE_CLAIM: u32 = 0x6000_0000;
    let inode = vfs::make_static_file_inode(b"mapped");
    let dentry = vfs::Dentry::new_root(inode.clone());
    let file = vfs::File::new(inode, dentry, vfs::OpenFlags::O_RDWR);
    let claim = super::NtFileShare::claim_mapping(&file, MAPPING_WRITE_CLAIM).unwrap();
    let section = super::NtSection::from_file_with_share(file.clone(), 0x1000, 0, claim);
    let mm = vmm::AddressSpace::new(0).unwrap();
    let base = hal::UserVirtAddr::new(0x4200_0000).unwrap();
    mm.mmap_with_may_at_file(vmm::MmapPlacement::FixedNoReplace(base), 0x1000, vmm::VmaProt::READ, vmm::VmaProt::READ,
        vmm::VmaFlags::PRIVATE | vmm::VmaFlags::NT_SECTION_VIEW, vmm::VmaBacking::Anonymous, section.view_file()).unwrap();
    drop(section);
    assert!(super::NtFileShare::claim(&file, FILE_WRITE_DATA, SHARE_READ).is_none(), "the view keeps the write-mapping claim");
    mm.munmap(base, 0x1000).unwrap();
    assert!(super::NtFileShare::claim(&file, FILE_WRITE_DATA, SHARE_READ).is_some(), "the last view released it");
}

/// A view of a pagefile-backed section keeps the section's pages alive after
/// the section itself is gone: the store is released with the last view.
#[test]
fn a_view_keeps_a_pagefile_sections_pages_after_the_section_closes() {
    use core::sync::atomic::{AtomicBool, Ordering};
    static RELEASED: AtomicBool = AtomicBool::new(false);
    struct Frames;
    impl Drop for Frames { fn drop(&mut self) { RELEASED.store(true, Ordering::SeqCst); } }
    let pages: alloc::sync::Arc<[u64]> = alloc::sync::Arc::from(alloc::vec![0x10_0000u64]);
    let section = super::NtSection::new(0x1000, super::SectionMemory::new(pages.clone(), alloc::sync::Arc::new(Frames))).unwrap();
    let mm = vmm::AddressSpace::new(0).unwrap();
    let base = hal::UserVirtAddr::new(0x4300_0000).unwrap();
    mm.mmap_with_may_at_file(vmm::MmapPlacement::FixedNoReplace(base), 0x1000, vmm::VmaProt::READ, vmm::VmaProt::READ,
        vmm::VmaFlags::SHARED | vmm::VmaFlags::NT_SECTION_VIEW, vmm::VmaBacking::KernelPages { pages, off: 0 }, section.view_file()).unwrap();
    drop(section);
    assert!(!RELEASED.load(Ordering::SeqCst), "the view keeps the pages it maps");
    mm.munmap(base, 0x1000).unwrap();
    assert!(RELEASED.load(Ordering::SeqCst), "the last view released them");
}
