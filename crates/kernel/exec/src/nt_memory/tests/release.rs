use super::*;

const BASE: u64 = 0x5000_0000;
const P: u64 = PAGE as u64;
const RW: VmaProt = VmaProt::READ.union(VmaProt::WRITE);

/// A heap-shaped allocation: `reserved` pages reserved, the first `committed`
/// of them committed, as a growable heap segment is laid out.
fn heap(as_: &AddressSpace, reserved: u64, committed: u64) -> UserVirtAddr {
    let a = allocate(as_, Some(UserVirtAddr::new(BASE).unwrap()), (reserved * P) as usize, RW, false).unwrap();
    allocate_or_commit(as_, Some(a.base), (committed * P) as usize, RW).unwrap();
    a.base
}

fn at(page: u64) -> UserVirtAddr { UserVirtAddr::new(BASE + page * P).unwrap() }

/// A heap shrinking its committed tail decommits the range past its last
/// live block. The pages return to reserved inside the same allocation, and
/// the heap can grow back over them with one commit.
#[test]
fn a_decommit_returns_a_committed_tail_to_the_reservation() {
    let as_ = AddressSpace::new(0x70_000).unwrap();
    heap(&as_, 16, 8);
    assert_eq!(free_virtual(&as_, BASE + 4 * P, 4 * P, MEM_DECOMMIT), Ok((at(4), (4 * P) as usize)));
    let q = query(&as_, at(5)).unwrap();
    assert!(!q.committed, "decommitted pages are reserved");
    assert_eq!(q.allocation_base.as_u64(), BASE);
    assert!(query(&as_, at(3)).unwrap().committed, "pages before the range stay committed");
    allocate_or_commit(&as_, Some(at(4)), (8 * P) as usize, RW).expect("a later commit spans the decommitted and never-committed pages as one reservation");
}

/// A decommit of size 0 at the allocation base covers the whole allocation
/// and answers with the size the caller passed.
#[test]
fn a_whole_decommit_keeps_the_reservation_and_reports_size_zero() {
    let as_ = AddressSpace::new(0x71_000).unwrap();
    heap(&as_, 8, 8);
    assert_eq!(free_virtual(&as_, BASE, 0, MEM_DECOMMIT), Ok((at(0), 0)));
    assert!(!query(&as_, at(7)).unwrap().committed);
}

/// A release of size 0 frees the allocation, not the VMA the base lands in:
/// a partly committed reservation is two VMAs and one allocation.
#[test]
fn a_release_of_size_zero_frees_every_fragment_of_the_allocation() {
    let as_ = AddressSpace::new(0x72_000).unwrap();
    heap(&as_, 16, 4);
    assert_eq!(free_virtual(&as_, BASE, 0, MEM_RELEASE), Ok((at(0), (16 * P) as usize)));
    assert_eq!(query(&as_, at(10)), Err(NtStatus::NotMapped), "the reserved tail is released too");
}

/// Two allocations placed back to back stay two allocations.
#[test]
fn an_abutting_allocation_is_not_part_of_the_released_one() {
    let as_ = AddressSpace::new(0x73_000).unwrap();
    let g = ALLOCATION_GRANULARITY;
    allocate(&as_, Some(UserVirtAddr::new(BASE).unwrap()), g as usize, RW, true).unwrap();
    allocate(&as_, Some(UserVirtAddr::new(BASE + g).unwrap()), g as usize, RW, true).unwrap();
    assert_eq!(free_virtual(&as_, BASE, 0, MEM_RELEASE), Ok((at(0), g as usize)));
    assert_eq!(query(&as_, UserVirtAddr::new(BASE + g).unwrap()).unwrap().allocation_base.as_u64(), BASE + g);
}

/// Releasing the head of an allocation leaves a remainder based where it
/// begins; releasing the middle leaves the head on the original base.
#[test]
fn a_partial_release_rebases_the_remainder_after_it() {
    let as_ = AddressSpace::new(0x74_000).unwrap();
    heap(&as_, 8, 8);
    assert_eq!(free_virtual(&as_, BASE + 2 * P, 2 * P, MEM_RELEASE), Ok((at(2), (2 * P) as usize)));
    assert_eq!(query(&as_, at(1)).unwrap().allocation_base.as_u64(), BASE);
    assert_eq!(query(&as_, at(5)).unwrap().allocation_base, at(4));
    assert_eq!(free_virtual(&as_, BASE + 4 * P, 0, MEM_RELEASE), Ok((at(4), (4 * P) as usize)));
    assert_eq!(query(&as_, at(7)), Err(NtStatus::NotMapped));
}

/// The base rounds down to its page and a nonzero size up to cover the last
/// page the unrounded range touched.
#[test]
fn an_unaligned_range_rounds_outward() {
    let as_ = AddressSpace::new(0x75_000).unwrap();
    heap(&as_, 4, 4);
    assert_eq!(free_virtual(&as_, BASE + 0x10, P, MEM_DECOMMIT), Ok((at(0), (2 * P) as usize)));
    assert!(query(&as_, at(2)).unwrap().committed);
}

/// The refusal ladder, in order.
#[test]
fn refusals_follow_the_reference_order() {
    let as_ = AddressSpace::new(0x76_000).unwrap();
    heap(&as_, 4, 2);
    assert_eq!(free_virtual(&as_, 0x10, 0, MEM_RELEASE), Err(FreeRefusal::InvalidParameter), "page zero");
    assert_eq!(free_virtual(&as_, BASE + 0x10_0000, 0, MEM_RELEASE), Err(FreeRefusal::MemoryNotAllocated));
    assert_eq!(free_virtual(&as_, BASE + P, 0, MEM_RELEASE), Err(FreeRefusal::FreeVmNotAtBase));
    assert_eq!(free_virtual(&as_, BASE + 3 * P, 2 * P, MEM_DECOMMIT), Err(FreeRefusal::UnableToFreeVm));
    assert_eq!(free_virtual(&as_, BASE, 0, 0), Err(FreeRefusal::InvalidParameter), "no free type");
    assert_eq!(free_virtual(&as_, BASE, 0, MEM_DECOMMIT | MEM_RELEASE), Err(FreeRefusal::InvalidParameter));
    assert_eq!(free_virtual(&as_, BASE, 0, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER), Err(FreeRefusal::InvalidParameter3));
    assert_eq!(free_virtual(&as_, BASE, P, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER), Err(FreeRefusal::ConflictingAddresses));
    assert_eq!(free_virtual(&as_, BASE, 9 * P, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS), Err(FreeRefusal::ConflictingAddresses), "coalesce skips the extent check");
    assert_eq!(free_virtual(&as_, BASE, P, MEM_COALESCE_PLACEHOLDERS), Err(FreeRefusal::InvalidParameter4));
    assert!(query(&as_, at(0)).unwrap().committed, "no refusal changed the allocation");
}

/// A section view is not a virtual-memory allocation.
#[test]
fn a_section_view_is_refused() {
    let as_ = AddressSpace::new(0x77_000).unwrap();
    let base = UserVirtAddr::new(BASE).unwrap();
    as_.mmap_nt_region(vmm::MmapPlacement::FixedNoReplace(base), PAGE, RW, RW,
        VmaFlags::PRIVATE | VmaFlags::NT_SECTION_VIEW, VmaBacking::Anonymous, vmm::NtProtect::NONE).unwrap();
    assert_eq!(free_virtual(&as_, BASE, 0, MEM_RELEASE), Err(FreeRefusal::InvalidParameter));
}
