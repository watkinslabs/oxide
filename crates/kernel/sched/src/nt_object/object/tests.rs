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

/// An image laid out from another file (a marked system-folder file laid out
/// as its runtime module): the section holds the image claim on the file it
/// was created over, each view holds it on the file whose pages it maps. Once
/// the section closes the marked file opens for writing while a view still
/// maps the runtime module, and the runtime module refuses writers until the
/// last view unmaps.
#[test]
fn a_substituted_image_view_holds_the_claim_on_the_file_it_maps() {
    const FILE_WRITE_DATA: u32 = 0x2;
    const SHARE_READ: u32 = 0x1;
    const IMAGE_CLAIM: u32 = 0x8000_0000 | 0x2000_0000;
    struct Pages;
    impl vmm::FileBacking for Pages {
        fn read_at(&self, _: u64, _: &mut [u8]) -> Result<usize, vmm::FileBackingError> { Ok(0) }
        fn size_hint(&self) -> u64 { 0x600 }
    }
    let file = |bytes: &'static [u8]| { let inode = vfs::make_static_file_inode(bytes); let dentry = vfs::Dentry::new_root(inode.clone()); vfs::File::new(inode, dentry, vfs::OpenFlags::O_RDONLY) };
    let (marked, runtime) = (file(b"marked"), file(b"runtime"));
    let image = alloc::sync::Arc::new(pe::image_section(&tiny_pe(), 0x600).unwrap());
    let claim = super::NtFileShare::claim_mapping(&marked, IMAGE_CLAIM).unwrap();
    let pages_claim = super::NtFileShare::claim_mapping(&runtime, IMAGE_CLAIM).unwrap();
    let section = super::NtSection::from_image(image, marked.clone(), alloc::sync::Arc::new(Pages), 0x0100_0000, Some(claim), Some(pages_claim));
    let mm = vmm::AddressSpace::new(0).unwrap();
    let base = hal::UserVirtAddr::new(0x4400_0000).unwrap();
    mm.mmap_with_may_at_file(vmm::MmapPlacement::FixedNoReplace(base), 0x1000, vmm::VmaProt::READ, vmm::VmaProt::READ,
        vmm::VmaFlags::PRIVATE | vmm::VmaFlags::NT_SECTION_VIEW, vmm::VmaBacking::Anonymous, section.view_file()).unwrap();
    assert!(super::NtFileShare::claim(&marked, FILE_WRITE_DATA, SHARE_READ).is_none(), "the section holds the marked file");
    drop(section);
    assert!(super::NtFileShare::claim(&marked, FILE_WRITE_DATA, SHARE_READ).is_some(), "no view maps the marked file");
    assert!(super::NtFileShare::claim(&runtime, FILE_WRITE_DATA, SHARE_READ).is_none(), "the view maps the runtime module");
    mm.munmap(base, 0x1000).unwrap();
    assert!(super::NtFileShare::claim(&runtime, FILE_WRITE_DATA, SHARE_READ).is_some(), "the last view released it");
}

/// A data-only image (one read-only section, no code: a forwarder module)
/// admits the execute-read view every loader requests for a module; the
/// span's own protection, not the request, governs its pages.
#[test]
fn a_data_only_image_section_admits_an_execute_read_view() {
    const READ_ONLY_DATA: u32 = 0x4000_0040;
    let mut bytes = tiny_pe();
    bytes[0x188 + 36..0x188 + 40].copy_from_slice(&READ_ONLY_DATA.to_le_bytes());
    let image = alloc::sync::Arc::new(pe::image_section(&bytes, 0x600).unwrap());
    assert!(!image.max_prot().exec, "the fixture has no executable span");
    struct Pages;
    impl vmm::FileBacking for Pages {
        fn read_at(&self, _: u64, _: &mut [u8]) -> Result<usize, vmm::FileBackingError> { Ok(0) }
        fn size_hint(&self) -> u64 { 0x600 }
    }
    let inode = vfs::make_static_file_inode(b"data-only");
    let file = vfs::File::new(inode.clone(), vfs::Dentry::new_root(inode), vfs::OpenFlags::O_RDONLY);
    let section = super::NtSection::from_image(image, file, alloc::sync::Arc::new(Pages), 0x0100_0000, None, None);
    let execute_read = vmm::VmaProt::READ | vmm::VmaProt::EXEC;
    assert!(execute_read.difference(section.protection()).is_empty(), "PAGE_EXECUTE_READ is within the image section's maximum");
}

/// One-section PE32+ image: headers, `.text` at RVA 0x1000.
fn tiny_pe() -> alloc::vec::Vec<u8> {
    let mut b = alloc::vec![0u8; 0x600]; b[..2].copy_from_slice(b"MZ"); b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes()); b[0x80..0x84].copy_from_slice(b"PE\0\0");
    b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); b[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); b[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    let o = 0x98; b[o..o + 2].copy_from_slice(&0x20bu16.to_le_bytes()); b[o + 16..o + 20].copy_from_slice(&0x1010u32.to_le_bytes()); b[o + 24..o + 32].copy_from_slice(&0x1000_0000u64.to_le_bytes()); b[o + 32..o + 36].copy_from_slice(&0x1000u32.to_le_bytes()); b[o + 36..o + 40].copy_from_slice(&0x200u32.to_le_bytes()); b[o + 56..o + 60].copy_from_slice(&0x3000u32.to_le_bytes()); b[o + 60..o + 64].copy_from_slice(&0x400u32.to_le_bytes());
    let s = 0x188; b[s..s + 8].copy_from_slice(b".text\0\0\0"); b[s + 8..s + 12].copy_from_slice(&0x200u32.to_le_bytes()); b[s + 12..s + 16].copy_from_slice(&0x1000u32.to_le_bytes()); b[s + 16..s + 20].copy_from_slice(&0x200u32.to_le_bytes()); b[s + 20..s + 24].copy_from_slice(&0x400u32.to_le_bytes()); b[s + 36..s + 40].copy_from_slice(&(0x6000_0020u32).to_le_bytes()); b[0x410] = 0xcc; b
}
