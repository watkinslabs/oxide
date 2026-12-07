use super::*;

const TOP64: u64 = IMAGE_RANGE_64.0 + IMAGE_RANGE_64.1;

/// Addresses come from the top of the range down, each leaving a granule free.
#[test]
fn addresses_are_taken_top_down_with_a_granule_gap() {
    let mut range = AddrRanges::new(IMAGE_RANGE_64);
    assert_eq!(reserved_size(0x7000), 0x2_0000, "one granule of image plus one of gap");
    let first = range.assign(reserved_size(0x7000)).unwrap();
    assert_eq!(first, TOP64 - 0x2_0000);
    let second = range.assign(reserved_size(0x1_0000)).unwrap();
    assert_eq!(second, first - 0x2_0000);
    assert_eq!(range.assign(IMAGE_RANGE_64.1), None, "an exhausted range assigns nothing");
}

/// A released address merges back, so the range returns to one free block.
#[test]
fn released_addresses_merge_back_into_the_range() {
    let mut range = AddrRanges::new(IMAGE_RANGE_32);
    let size = reserved_size(0x7000);
    let (a, b, c) = (range.assign(size).unwrap(), range.assign(size).unwrap(), range.assign(size).unwrap());
    range.release(b, size);
    assert_eq!(range.free.len(), 2, "a hole between two live addresses");
    assert_eq!(range.assign(size), Some(b), "the hole is reused");
    range.release(b, size);
    range.release(a, size);
    range.release(c, size);
    assert_eq!(range, AddrRanges::new(IMAGE_RANGE_32), "every release coalesced");
}

/// One record per image file: every holder sees one address, assigned once,
/// and the address returns to the range with the last holder.
#[test]
fn an_image_keeps_one_address_until_its_last_holder_goes() {
    // The image address range is process-wide: serialise the tests that allocate from it.
    let _serial = crate::tests::common::hosted_global_test_lock();
    const KEY: u64 = 0xfeed_0001;
    let section = NtImageMap::for_image(KEY);
    let view = NtImageMap::for_image(KEY);
    assert!(Arc::ptr_eq(&section, &view), "one record per image file");
    assert_eq!(section.address(0x1_8000_0000, 0x7000, false), 0, "only a DLL takes an address");
    let address = section.address(0x1_8000_0000, 0x7000, true);
    assert!(address >= IMAGE_RANGE_64.0 && address < TOP64, "{address:#x}");
    assert_eq!(view.address(0x1_8000_0000, 0x7000, true), address, "assigned once");
    drop(section);
    assert_eq!(NtImageMap::for_image(KEY).current(), address, "a view still holds it");
    drop(view);
    let next = NtImageMap::for_image(KEY);
    assert_eq!(next.current(), 0, "the last holder released the record");
    assert_eq!(next.address(0x1_8000_0000, 0x7000, true), address, "and returned its address to the range");
    let low = NtImageMap::for_image(KEY + 1);
    let address32 = low.address(0x1000_0000, 0x7000, true);
    assert!(address32 >= IMAGE_RANGE_32.0 && address32 < IMAGE_RANGE_32.0 + IMAGE_RANGE_32.1, "a low base takes the 32-bit range");
}

/// The view's VMAs are the hold: the address outlives the section while a
/// view maps the image, and returns to the range when the view is unmapped.
#[test]
fn an_image_address_is_released_with_the_last_view_vma() {
    // The image address range is process-wide: serialise the tests that allocate from it.
    let _serial = crate::tests::common::hosted_global_test_lock();
    use vmm::{AddressSpace, MmapPlacement, VmaBacking, VmaFlags, VmaProt};
    const KEY: u64 = 0xfeed_0100;
    let section = NtImageMap::for_image(KEY);
    let address = section.address(0x1_8000_0000, 0x3000, true);
    assert_ne!(address, 0);
    let as_ = AddressSpace::new(0x7_7000).unwrap();
    let view = as_.mmap_with_may_at_file(MmapPlacement::Advisory(None), 0x3000, VmaProt::READ, VmaProt::READ,
        VmaFlags::PRIVATE | VmaFlags::NT_SECTION_VIEW, VmaBacking::Anonymous, Some(view_file(None, &section))).unwrap();
    // A protection split leaves two VMAs holding the one record.
    as_.mprotect(view, 0x1000, VmaProt::empty()).unwrap();
    drop(section);
    assert_eq!(NtImageMap::for_image(KEY).current(), address, "the view holds the address after the section closed");
    as_.munmap(view, 0x3000).unwrap();
    assert_eq!(NtImageMap::for_image(KEY).current(), 0, "unmapping the last view released it");
}
