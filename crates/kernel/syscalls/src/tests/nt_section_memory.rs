//! Pagefile-backed sections: every view maps the section's own pages shared,
//! and a DIB over the section resolves to that same run.
use super::*;
use crate::nt_section_image::{SECTION_MAP_READ, SECTION_MAP_WRITE};

const PAGE: usize = hal::PAGE_SIZE_BYTES as usize;

fn pages_of(source: ViewSource) -> (Arc<[u64]>, usize, vmm::VmaFlags) {
    match source {
        ViewSource::Mapped(vmm::VmaBacking::KernelPages { pages, off }, sharing) => (pages, off, sharing),
        ViewSource::Mapped(other, _) => panic!("not the section's pages: {other:?}"),
        ViewSource::File(..) => panic!("not a file section"),
    }
}

/// Two views of one section, at different offsets, map the very pages the
/// section owns and map them shared: a write through one is what the other
/// reads, as the reference's views of one section are one store.
#[test]
fn every_view_of_a_pagefile_section_maps_the_sections_own_pages_shared() {
    let table = NtHandleTable::new();
    let section = table.new_section(3 * PAGE, alloc(3 * PAGE).unwrap()).unwrap().section().unwrap();
    let (first, first_off, first_sharing) = pages_of(view_source(&section, 0, false).unwrap());
    let (second, second_off, second_sharing) = pages_of(view_source(&section, PAGE as u64, false).unwrap());
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!((first_off, second_off), (0, PAGE));
    assert_eq!((first_sharing, second_sharing), (vmm::VmaFlags::SHARED, vmm::VmaFlags::SHARED));
    let run = run(&section).unwrap();
    assert_eq!(&run.pages()[..], &first[..]);
    // The run is zeroed, and a write at the second view's first byte is the
    // first view's byte one page in.
    // SAFETY: the run covers three pages; both accesses stay inside it.
    unsafe {
        assert_eq!(core::ptr::read(run.base().add(PAGE)), 0);
        core::ptr::write(first[1] as *mut u8, 0x5a);
        assert_eq!(core::ptr::read(run.base().add(PAGE)), 0x5a);
    }
}

/// A write-copy view maps the same pages private: the address space copies a
/// page on its first write instead of writing the section.
#[test]
fn a_write_copy_view_maps_the_sections_pages_private() {
    let table = NtHandleTable::new();
    let section = table.new_section(PAGE, alloc(PAGE).unwrap()).unwrap().section().unwrap();
    let (shared, _, shared_flags) = pages_of(view_source(&section, 0, false).unwrap());
    let (private, _, private_flags) = pages_of(view_source(&section, 0, true).unwrap());
    assert!(Arc::ptr_eq(&shared, &private));
    assert_eq!((shared_flags, private_flags), (vmm::VmaFlags::SHARED, vmm::VmaFlags::PRIVATE));
}

/// Pages some other owner holds are mapped like any section's, but they are
/// no run a DIB may draw into.
#[test]
fn pages_without_a_section_run_owner_give_no_dib_run() {
    let foreign = NtSection::new(PAGE, SectionMemory::new(Arc::from(alloc::vec![0x10_0000u64]), Arc::new(()))).unwrap();
    assert!(run(&foreign).is_none());
    let (pages, _, sharing) = pages_of(view_source(&foreign, 0, false).unwrap());
    assert_eq!((&pages[..], sharing), (&[0x10_0000u64][..], vmm::VmaFlags::SHARED));
}

/// A DIB over a section needs a handle that admits a read-write view of a
/// writable pagefile-backed section; it then draws into the section's run.
#[test]
fn a_dib_resolves_the_run_only_through_a_writable_section_handle() {
    let table = NtHandleTable::new();
    let object = table.new_section(2 * PAGE, alloc(2 * PAGE).unwrap()).unwrap();
    let section = object.section().unwrap();
    let writable = table.insert(Arc::clone(&object), SECTION_MAP_WRITE | SECTION_MAP_READ).unwrap();
    let read_only = table.insert(Arc::clone(&object), SECTION_MAP_READ).unwrap();
    let resolved = dib_run(&table, u64::from(writable.raw())).unwrap();
    assert!(Arc::ptr_eq(&resolved, &run(&section).unwrap()));
    assert!(dib_run(&table, u64::from(read_only.raw())).is_none());
    assert!(dib_run(&table, 0xfff0).is_none());
    assert!(dib_run(&table, u64::MAX).is_none());
    // A section created read-only admits no writable bits.
    let fixed = table.new_section_with_protection(PAGE, 0, vmm::VmaProt::READ, alloc(PAGE).unwrap()).unwrap();
    let fixed = table.insert(fixed, SECTION_MAP_WRITE).unwrap();
    assert!(dib_run(&table, u64::from(fixed.raw())).is_none());
    // An object that is not a section supplies no bits.
    let event = table.insert(table.new_event(true, false), SECTION_MAP_WRITE).unwrap();
    assert!(dib_run(&table, u64::from(event.raw())).is_none());
}

fn section_file() -> vfs::FileRef {
    let inode = net::sock::make_inet_socket_inode(Arc::new(net::sock::InetSocket::new_udp()));
    let dentry = vfs::Dentry::new(None, "section-file".into(), inode.clone());
    vfs::File::new(inode, dentry, vfs::OpenFlags::O_RDWR)
}

/// A view of a section over a file maps the file shared, so a write through
/// the view reaches the file a later read and every other view see (the
/// resource updater writes a module through a read-write view, then copies
/// the file); a write-copy view of it is private.
#[test]
fn a_file_sections_view_maps_its_file_shared_and_a_write_copy_view_private() {
    let table = NtHandleTable::new();
    let file = section_file();
    let section = table.new_file_section(file.clone(), PAGE).section().unwrap();
    let sharing = |write_copy| match view_source(&section, 0, write_copy).unwrap() {
        ViewSource::File(mapped, sharing) => { assert!(vfs::FileRef::ptr_eq(&mapped, &file)); sharing }
        ViewSource::Mapped(..) => panic!("a file section maps its file"),
    };
    assert_eq!((sharing(false), sharing(true)), (vmm::VmaFlags::SHARED, vmm::VmaFlags::PRIVATE));
}
