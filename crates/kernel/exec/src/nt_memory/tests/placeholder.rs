//! Placeholder regions, in the order the reference's extended allocation
//! test drives them: reserve, replace, release back to a placeholder,
//! split, coalesce.
use super::*;
use super::super::request::*;
use super::super::release::*;

const P: u64 = PAGE as u64;
const SIZE: u64 = 0x10000;

fn pp(word: u32) -> PageProtection { PageProtection::from_word(word).unwrap() }
fn ex(as_: &AddressSpace, base: u64, size: u64, alloc_type: u32, word: u32) -> Result<NtAllocation, NtStatus> {
    let req = admit(0, base, size, alloc_type, word, true).map_err(|_| NtStatus::InvalidParameter)?;
    allocate_virtual(as_, req, pp(word))
}
fn region(as_: &AddressSpace, va: u64) -> (u64, u64) {
    let r = as_.nt_region(UserVirtAddr::new(va).unwrap()).unwrap();
    (r.start.as_u64(), r.end.as_u64() - r.start.as_u64())
}

#[test]
fn a_placeholder_is_replaced_released_back_and_replaced_again() {
    let as_ = AddressSpace::new(0xa1_000).unwrap();
    assert!(admit(0, 0, SIZE, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, 0x04, true).is_err(), "a placeholder is no-access");
    let a = ex(&as_, 0, SIZE, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, 0x01).unwrap();
    let base = a.base.as_u64();
    let q = query(&as_, a.base).unwrap();
    assert!(!q.committed);
    assert_eq!(q.allocation_word, 0x01);
    assert_eq!(ex(&as_, base, SIZE, MEM_COMMIT, 0x04), Err(NtStatus::ConflictingAddresses), "a free placeholder is never committed");
    ex(&as_, base, SIZE, MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER, 0x04).unwrap();
    assert_eq!((query(&as_, a.base).unwrap().protect_word, query(&as_, a.base).unwrap().committed), (0x04, true));
    assert_eq!(free_virtual(&as_, base, SIZE, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER), Ok((a.base, SIZE as usize)));
    let q = query(&as_, a.base).unwrap();
    assert_eq!((q.committed, q.allocation_word, q.size), (false, 0x01, SIZE as usize));
    ex(&as_, base, SIZE, MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER, 0x02).unwrap();
    assert_eq!(query(&as_, a.base).unwrap().allocation_word, 0x02);
    free_virtual(&as_, base, SIZE, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER).unwrap();
    assert_eq!(ex(&as_, base, SIZE, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, 0x01), Err(NtStatus::ConflictingAddresses));
    assert_eq!(ex(&as_, base, P, MEM_RESERVE | MEM_REPLACE_PLACEHOLDER, 0x01), Err(NtStatus::ConflictingAddresses), "part of a placeholder");
    assert_eq!(ex(&as_, base + 0x20_0000, SIZE, MEM_RESERVE | MEM_REPLACE_PLACEHOLDER, 0x04), Err(NtStatus::InvalidParameter), "no region");
    assert_eq!(free_virtual(&as_, base, 0, MEM_RELEASE), Ok((a.base, SIZE as usize)));
}

#[test]
fn replacing_a_region_that_is_not_a_free_placeholder_is_invalid() {
    let as_ = AddressSpace::new(0xa2_000).unwrap();
    let a = ex(&as_, 0, SIZE, MEM_RESERVE, 0x01).unwrap();
    assert_eq!(ex(&as_, a.base.as_u64(), SIZE, MEM_RESERVE | MEM_REPLACE_PLACEHOLDER, 0x04), Err(NtStatus::InvalidParameter));
    assert_eq!(free_virtual(&as_, a.base.as_u64(), SIZE, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER), Err(FreeRefusal::ConflictingAddresses));
}

#[test]
fn a_placeholder_splits_in_three_and_each_part_releases() {
    let as_ = AddressSpace::new(0xa3_000).unwrap();
    let p = ex(&as_, 0, SIZE, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, 0x01).unwrap().base.as_u64();
    assert_eq!(free_virtual(&as_, p, SIZE, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER), Err(FreeRefusal::ConflictingAddresses));
    let (p1, p2) = (p + SIZE / 2, p + SIZE / 2 + SIZE / 4);
    free_virtual(&as_, p1, SIZE / 4, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER).unwrap();
    assert_eq!(region(&as_, p), (p, SIZE / 2));
    assert_eq!(region(&as_, p1), (p1, SIZE / 4));
    assert_eq!(region(&as_, p2), (p2, SIZE / 4));
    for base in [p, p1, p2] { free_virtual(&as_, base, 0, MEM_RELEASE).unwrap(); }
    assert!(query(&as_, UserVirtAddr::new(p).unwrap()).is_err());
}

#[test]
fn split_placeholders_coalesce_only_exactly() {
    let as_ = AddressSpace::new(0xa4_000).unwrap();
    let p1 = ex(&as_, 0, SIZE, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, 0x01).unwrap().base.as_u64();
    assert_eq!(free_virtual(&as_, p1, 0, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER), Err(FreeRefusal::InvalidParameter3));
    let (p2, p3) = (p1 + SIZE / 4, p1 + SIZE / 2);
    free_virtual(&as_, p1, SIZE / 4, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER).unwrap();
    free_virtual(&as_, p2, SIZE / 4, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER).unwrap();
    assert_eq!((region(&as_, p1), region(&as_, p2), region(&as_, p3)), ((p1, SIZE / 4), (p2, SIZE / 4), (p3, SIZE / 2)));
    assert_eq!(free_virtual(&as_, p1, SIZE / 4, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS), Err(FreeRefusal::ConflictingAddresses), "one region");
    assert_eq!(free_virtual(&as_, p1, SIZE, MEM_COALESCE_PLACEHOLDERS), Err(FreeRefusal::InvalidParameter4));
    assert_eq!(free_virtual(&as_, p1, SIZE + P, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS), Err(FreeRefusal::ConflictingAddresses));
    assert_eq!(free_virtual(&as_, p1, SIZE - P, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS), Err(FreeRefusal::ConflictingAddresses));
    assert_eq!(free_virtual(&as_, p1 + P, SIZE - P, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS), Err(FreeRefusal::ConflictingAddresses));
    assert_eq!(free_virtual(&as_, p1, 0, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS), Err(FreeRefusal::InvalidParameter3));
    assert_eq!(free_virtual(&as_, p1, SIZE, MEM_RELEASE), Err(FreeRefusal::UnableToFreeVm));
    assert_eq!(free_virtual(&as_, p1, SIZE, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS), Ok((UserVirtAddr::new(p1).unwrap(), SIZE as usize)));
    assert_eq!(region(&as_, p1), (p1, SIZE));
    // A replaced part blocks coalescing.
    free_virtual(&as_, p1, SIZE / 4, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER).unwrap();
    ex(&as_, p2, SIZE - SIZE / 4, MEM_RESERVE | MEM_REPLACE_PLACEHOLDER, 0x04).unwrap();
    assert_eq!(free_virtual(&as_, p1, SIZE, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS), Err(FreeRefusal::ConflictingAddresses));
    assert_eq!(free_virtual(&as_, p2, SIZE - SIZE / 4, MEM_RELEASE), Ok((UserVirtAddr::new(p2).unwrap(), (SIZE - SIZE / 4) as usize)));
    assert_eq!(free_virtual(&as_, p1, SIZE / 4, MEM_RELEASE), Ok((UserVirtAddr::new(p1).unwrap(), (SIZE / 4) as usize)));
}

/// A view can replace a placeholder and be returned to one.
#[test]
fn a_view_replaces_a_placeholder_and_returns_it() {
    use super::super::placeholder::*;
    let as_ = AddressSpace::new(0xa5_000).unwrap();
    let base = ex(&as_, 0, SIZE, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, 0x01).unwrap().base;
    assert_eq!(check_replace(&as_, base, P as usize), Err(NtStatus::ConflictingAddresses));
    check_replace(&as_, base, SIZE as usize).unwrap();
    let rw = VmaProt::READ | VmaProt::WRITE;
    let mapped = as_.mmap_with_may_at(vmm::MmapPlacement::ReplacePlaceholder(base), SIZE as usize, rw, rw,
        VmaFlags::SHARED | VmaFlags::NT_SECTION_VIEW | VIEW_PLACEHOLDER, VmaBacking::Anonymous).unwrap();
    assert_eq!(mapped, base);
    assert!(as_.set_mapping_origin(base, pp(0x04).recorded()));
    assert!(query(&as_, base).unwrap().mapped_view);
    assert!(view_preservable(as_.find_vma(base).unwrap().flags));
    crate::nt_unmap::unmap_range(&as_, base, SIZE as usize).unwrap();
    restore_free(&as_, base, SIZE as usize).unwrap();
    assert!(as_.nt_region(base).unwrap().free_placeholder);
    // A replacing placement over anything else is refused.
    let other = ex(&as_, 0, SIZE, MEM_RESERVE, 0x01).unwrap().base;
    assert_eq!(as_.mmap_with_may_at(vmm::MmapPlacement::ReplacePlaceholder(other), SIZE as usize, rw, rw,
        VmaFlags::SHARED, VmaBacking::Anonymous), Err(vmm::MmapError::Exists));
}
