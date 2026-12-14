//! Hole choice under an address limit.
use super::super::placement::free_slot;

const G: u64 = 0x1_0000;

#[test]
fn slot_is_the_highest_or_lowest_aligned_hole_inside_the_window() {
    let mapped = vmm::AddressSpace::new(0).unwrap();
    for (start, len) in [(0x2_0000, 0x1_0000), (0x5_0000, 0x1_8000)] {
        mapped.mmap(hal::UserVirtAddr::new(start), len, vmm::VmaProt::READ,
            vmm::VmaFlags::PRIVATE, vmm::VmaBacking::Anonymous, true).unwrap();
    }
    assert_eq!(free_slot(&mapped, 0x1000, 0x5_1000, 0x6_7000, G, true), None);
    assert_eq!(free_slot(&mapped, 0x1000, G, 0x8_0000, G, true), Some(0x7_0000));
    assert_eq!(free_slot(&mapped, 0x1000, G, 0x8_0000, G, false), Some(0x1_0000));
    // The tail of the second mapping pushes an aligned slot past it.
    assert_eq!(free_slot(&mapped, 0x1000, 0x5_0000, 0x7_0000, G, false), None);
    assert_eq!(free_slot(&mapped, 0x1000, 0x5_0000, 0x7_1000, G, false), Some(0x7_0000));
    // A hole smaller than the request is skipped.
    assert_eq!(free_slot(&mapped, 0x2_0000, G, 0x5_0000, G, true), Some(0x3_0000));
    assert_eq!(free_slot(&mapped, 0x3_0000, G, 0x5_0000, G, true), None);
    let empty = vmm::AddressSpace::new(0).unwrap();
    assert_eq!(free_slot(&empty, 0x1000, G, 0x1000, G, true), None, "an empty window");
    // Inside one hole the direction picks its top or its bottom.
    assert_eq!(free_slot(&empty, 0x1000, G, 0x10_0000, G, true), Some(0xf_0000));
    assert_eq!(free_slot(&empty, 0x1000, G, 0x10_0000, G, false), Some(G));
}
