//! Protection words per VMA: the allocation protection never narrows later
//! commits or changes of private memory, every word reports back as itself,
//! and a view admits only access inside its allocation protection.
use super::*;
use super::super::request::{admit, MEM_COMMIT, MEM_RESERVE};
use super::super::protection::*;

const BASE: u64 = 0x6000_0000;
const P: usize = PAGE;

fn pp(word: u8) -> PageProtection { PageProtection::from_word(word as u32).unwrap() }
fn at(page: u64) -> UserVirtAddr { UserVirtAddr::new(BASE + page * P as u64).unwrap() }
fn words(as_: &AddressSpace, va: UserVirtAddr) -> (u32, u32) { let q = query(as_, va).unwrap(); (q.protect_word, q.allocation_word) }
fn alloc(as_: &AddressSpace, size: usize, alloc_type: u32, word: u8) -> Result<NtAllocation, NtStatus> {
    allocate_virtual(as_, admit(0, BASE, size as u64, alloc_type, word as u32, false).unwrap(), pp(word))
}

/// A region reserved no-access is committed and reprotected wider, and each
/// change reports the previous word (the kernel32 virtual sequence that
/// commits no-access, then read-only, then read-write, then writes).
#[test]
fn a_no_access_reservation_commits_and_reprotects_to_wider_access() {
    let as_ = AddressSpace::new(0x91_000).unwrap();
    alloc(&as_, 0x10000, MEM_RESERVE, PAGE_NOACCESS).unwrap();
    allocate_virtual(&as_, admit(0, BASE, P as u64, MEM_COMMIT, 0x01, false).unwrap(), pp(PAGE_NOACCESS)).unwrap();
    assert_eq!(words(&as_, at(0)), (PAGE_NOACCESS as u32, PAGE_NOACCESS as u32));
    assert_eq!(protect_virtual(&as_, at(0), P, pp(PAGE_READONLY)), Ok(PAGE_NOACCESS as u32));
    assert_eq!(protect_virtual(&as_, at(0), P, pp(PAGE_READWRITE)), Ok(PAGE_READONLY as u32));
    assert_eq!(words(&as_, at(0)), (PAGE_READWRITE as u32, PAGE_NOACCESS as u32), "the allocation protection is kept");
    assert_eq!(query(&as_, at(0)).unwrap().protection, VmaProt::READ | VmaProt::WRITE);
    // A commit of read-write into the remaining no-access reservation.
    allocate_virtual(&as_, admit(0, BASE + P as u64, P as u64, MEM_COMMIT, 0x04, false).unwrap(), pp(PAGE_READWRITE)).unwrap();
    assert_eq!(words(&as_, at(1)), (PAGE_READWRITE as u32, PAGE_NOACCESS as u32));
}

/// Read-only installs read-only leaf rights and reports read-only; every
/// private word reports back as itself.
#[test]
fn every_private_word_reports_back_as_itself() {
    let as_ = AddressSpace::new(0x92_000).unwrap();
    alloc(&as_, P, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY).unwrap();
    assert_eq!(query(&as_, at(0)).unwrap().protection, VmaProt::READ, "read-only is not writable");
    let mut previous = PAGE_READONLY as u32;
    for word in [PAGE_NOACCESS, PAGE_READWRITE, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_READONLY] {
        assert_eq!(protect_virtual(&as_, at(0), P, pp(word)), Ok(previous));
        assert_eq!(words(&as_, at(0)).0, word as u32);
        previous = word as u32;
    }
}

/// Private memory refuses both write-copy words at allocation, commit and
/// protection change.
#[test]
fn private_memory_refuses_write_copy() {
    let as_ = AddressSpace::new(0x93_000).unwrap();
    assert_eq!(alloc(&as_, P, MEM_RESERVE | MEM_COMMIT, PAGE_WRITECOPY), Err(NtStatus::InvalidPageProtection));
    alloc(&as_, 2 * P, MEM_RESERVE, PAGE_READWRITE).unwrap();
    assert_eq!(allocate_virtual(&as_, admit(0, BASE, P as u64, MEM_COMMIT, 0x80, false).unwrap(), pp(PAGE_EXECUTE_WRITECOPY)),
        Err(NtStatus::InvalidPageProtection));
    allocate_virtual(&as_, admit(0, BASE, P as u64, MEM_COMMIT, 0x04, false).unwrap(), pp(PAGE_READWRITE)).unwrap();
    assert_eq!(protect_virtual(&as_, at(0), P, pp(PAGE_WRITECOPY)), Err(NtStatus::InvalidPageProtection));
    assert_eq!(words(&as_, at(0)).0, PAGE_READWRITE as u32, "a refusal changes nothing");
}

fn view(as_: &AddressSpace, pages: usize, word: u8, image: bool) -> UserVirtAddr {
    let p = pp(word);
    let flags = VmaFlags::PRIVATE | VmaFlags::NT_SECTION_VIEW | if image { VmaFlags::NT_IMAGE_VIEW } else { VmaFlags::empty() };
    let base = as_.mmap_with_may_at(vmm::MmapPlacement::FixedNoReplace(at(0)), pages * P, p.prot, p.prot, flags, VmaBacking::Anonymous).unwrap();
    assert!(as_.set_mapping_origin(base, if image { vmm::NtProtect::NONE } else { p.recorded() }));
    base
}

/// A read-write data view admits write-copy (read access) but not execute;
/// a write-copy view admits read-only but not read-write.
#[test]
fn a_view_admits_only_access_inside_its_allocation_protection() {
    let as_ = AddressSpace::new(0x94_000).unwrap();
    let base = view(&as_, 2, PAGE_READWRITE, false);
    assert_eq!(protect_virtual(&as_, base, P, pp(PAGE_WRITECOPY)), Ok(PAGE_READWRITE as u32));
    assert_eq!(words(&as_, base), (PAGE_WRITECOPY as u32, PAGE_READWRITE as u32));
    assert_eq!(protect_virtual(&as_, base, P, pp(PAGE_EXECUTE_READWRITE)), Err(NtStatus::InvalidPageProtection));
    let as2 = AddressSpace::new(0x95_000).unwrap();
    let wc = view(&as2, 1, PAGE_WRITECOPY, false);
    assert_eq!(words(&as2, wc), (PAGE_WRITECOPY as u32, PAGE_WRITECOPY as u32));
    assert_eq!(protect_virtual(&as2, wc, P, pp(PAGE_READWRITE)), Err(NtStatus::InvalidPageProtection));
    assert_eq!(protect_virtual(&as2, wc, P, pp(PAGE_READONLY)), Ok(PAGE_WRITECOPY as u32));
}

/// Two pages with the same leaf rights but different words stay distinct.
#[test]
fn pages_with_the_same_rights_and_different_words_never_merge() {
    let as_ = AddressSpace::new(0x96_000).unwrap();
    let base = view(&as_, 2, PAGE_READWRITE, false);
    let second = at(1);
    protect_virtual(&as_, second, P, pp(PAGE_WRITECOPY)).unwrap();
    assert_eq!(query(&as_, base).unwrap().protection, query(&as_, second).unwrap().protection);
    assert_eq!(words(&as_, base).0, PAGE_READWRITE as u32);
    assert_eq!(words(&as_, second).0, PAGE_WRITECOPY as u32);
    assert_eq!(query(&as_, base).unwrap().size, P, "the first page is its own VMA");
}

/// An image view reports execute-write-copy allocation protection and its
/// writable pages as write-copy; a read-write request records write-copy.
#[test]
fn an_image_view_reports_write_copy() {
    let as_ = AddressSpace::new(0x97_000).unwrap();
    let base = view(&as_, 1, PAGE_EXECUTE_READWRITE, true);
    assert_eq!(words(&as_, base), (PAGE_EXECUTE_WRITECOPY as u32, PAGE_EXECUTE_WRITECOPY as u32));
    assert_eq!(protect_virtual(&as_, base, P, pp(PAGE_READWRITE)), Ok(PAGE_EXECUTE_WRITECOPY as u32));
    assert_eq!(words(&as_, base).0, PAGE_WRITECOPY as u32);
}

#[test]
fn words_validate_and_install_their_leaf_rights() {
    let rwx = VmaProt::READ | VmaProt::WRITE | VmaProt::EXEC;
    for (word, prot) in [(PAGE_NOACCESS, VmaProt::empty()), (PAGE_READONLY, VmaProt::READ), (PAGE_READWRITE, VmaProt::READ | VmaProt::WRITE),
        (PAGE_WRITECOPY, VmaProt::READ | VmaProt::WRITE), (PAGE_EXECUTE, VmaProt::EXEC), (PAGE_EXECUTE_READ, VmaProt::READ | VmaProt::EXEC),
        (PAGE_EXECUTE_READWRITE, rwx), (PAGE_EXECUTE_WRITECOPY, rwx)] {
        assert_eq!(pp(word), PageProtection { word, prot });
    }
    for bad in [0u32, 0x03, 0x11, 0x104, 0x1_0004] { assert_eq!(PageProtection::from_word(bad), Err(NtStatus::InvalidPageProtection)); }
}

/// The process-memory writer reprotects with the operation modifiers set;
/// they carry nothing into the protection.
#[test]
fn operation_modifier_bits_are_accepted_and_carry_nothing() {
    let rwx = VmaProt::READ | VmaProt::WRITE | VmaProt::EXEC;
    assert_eq!(PageProtection::from_word(0x6000_0040), Ok(PageProtection { word: PAGE_EXECUTE_READWRITE, prot: rwx }));
    assert_eq!(PageProtection::from_word(0x4000_0002), Ok(PageProtection { word: PAGE_READONLY, prot: VmaProt::READ }));
    assert_eq!(PageProtection::from_word(0x6000_0000), Err(NtStatus::InvalidPageProtection));
}
