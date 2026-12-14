use super::*;

#[test]
fn protect_applies_the_shared_page_table_transition() {
    use core::sync::atomic::{AtomicU64, Ordering};
    const ROOT: u64 = 0xb365_7000;
    const BASE: u64 = 0x4000_0000;
    static FLUSHED: AtomicU64 = AtomicU64::new(0);
    static BACKEND: vmm::MprotectBackend = vmm::MprotectBackend {
        change: |mm, step| {
            if mm.root_pa() != ROOT { return None; }
            assert_eq!(step.prot, VmaProt::READ);
            assert_eq!(step.start.as_u64(), BASE);
            Some(BASE..BASE + PAGE as u64)
        },
        flush: |mm, range| {
            if mm.root_pa() == ROOT { FLUSHED.store(range.end, Ordering::Release); }
        },
    };
    vmm::install_mprotect_backend(&BACKEND);
    let as_ = AddressSpace::new(ROOT).unwrap();
    let a = allocate(&as_, Some(UserVirtAddr::new(BASE).unwrap()), PAGE,
        VmaProt::READ | VmaProt::WRITE, true).unwrap();
    protect(&as_, a.base, a.size, VmaProt::READ).unwrap();
    assert_eq!(FLUSHED.load(Ordering::Acquire), BASE + PAGE as u64);
}

#[test]
fn allocation_query_protect_and_exact_free_follow_one_vma() {
    let as_ = AddressSpace::new(0x20_000).unwrap();
    let a = allocate(&as_, Some(UserVirtAddr::new(0x4000_0000).unwrap()), PAGE * 2, VmaProt::READ | VmaProt::WRITE, true).unwrap();
    let q = query(&as_, UserVirtAddr::new(0x4000_1000).unwrap()).unwrap();
    assert_eq!(q.base.as_u64(), 0x4000_1000); assert_eq!(q.size, PAGE); assert_eq!(q.may_protection, VmaProt::READ | VmaProt::WRITE | VmaProt::EXEC); assert_eq!(q.allocation_word, 0x04);
    assert_eq!(protect(&as_, a.base, a.size, VmaProt::READ).unwrap(), VmaProt::READ | VmaProt::WRITE);
    assert_eq!(free(&as_, a), NtStatus::Success); assert_eq!(query(&as_, a.base), Err(NtStatus::NotMapped));
}

#[test]
fn requested_address_is_fixed_and_conflicts_are_not_relocated() {
    let as_ = AddressSpace::new(0x20_000).unwrap();
    let first = allocate(&as_, Some(UserVirtAddr::new(0x4000_0000).unwrap()), PAGE, VmaProt::READ, true).unwrap();
    assert_eq!(allocate(&as_, Some(first.base), PAGE, VmaProt::READ, true), Err(NtStatus::ConflictingAddresses));
    assert_eq!(query(&as_, first.base).unwrap().base, first.base);
}

#[test]
fn invalid_and_wx_requests_do_not_change_the_address_space() {
    let as_ = AddressSpace::new(0x20_000).unwrap();
    assert_eq!(allocate(&as_, None, 0, VmaProt::READ, true), Err(NtStatus::InvalidParameter));
    let wx = allocate(&as_, None, PAGE, VmaProt::WRITE | VmaProt::EXEC, true).unwrap();
    assert_eq!(wx.size, PAGE);
    assert_eq!(as_.vma_count(), 1);
}

#[test]
fn free_can_split_a_merged_extent_without_removing_neighbors() {
    let as_ = AddressSpace::new(0x20_000).unwrap();
    let a = allocate(&as_, None, PAGE * 2, VmaProt::READ, true).unwrap();
    assert_eq!(free(&as_, NtAllocation { size: PAGE, ..a }), NtStatus::Success);
    assert_eq!(query(&as_, a.base), Err(NtStatus::NotMapped));
    assert_eq!(query(&as_, UserVirtAddr::new(a.base.as_u64() + PAGE as u64).unwrap()).unwrap().size, PAGE);
}

#[test]
fn protect_rejects_unaligned_or_cross_vma_ranges() {
    let as_ = AddressSpace::new(0x20_000).unwrap();
    let a = allocate(&as_, None, PAGE * 2, VmaProt::READ | VmaProt::WRITE, true).unwrap();
    assert_eq!(protect(&as_, UserVirtAddr::new(a.base.as_u64() + 1).unwrap(), PAGE, VmaProt::READ), Err(NtStatus::InvalidParameter));
    assert_eq!(protect(&as_, a.base, PAGE * 3, VmaProt::READ), Err(NtStatus::InvalidParameter));
    assert_eq!(query(&as_, a.base).unwrap().protection, VmaProt::READ | VmaProt::WRITE);
}

#[test]
fn windows_page_protections_translate_without_accepting_modifiers() {
    assert_eq!(windows_protection(0x01), Ok(VmaProt::empty()));
    assert_eq!(windows_protection(0x20), Ok(VmaProt::READ | VmaProt::EXEC));
    assert_eq!(windows_protection(0x40), Ok(VmaProt::READ | VmaProt::WRITE | VmaProt::EXEC));
    assert_eq!(windows_protection(0x104), Err(NtStatus::InvalidParameter));
}

#[test]
fn section_views_cannot_gain_execute_or_write_access() {
    let maximum = VmaProt::READ | VmaProt::EXEC;
    assert_eq!(section_view_protection(maximum, VmaProt::READ), Ok(VmaProt::READ));
    assert_eq!(section_view_protection(maximum, maximum), Ok(maximum));
    assert_eq!(section_view_protection(maximum, VmaProt::READ | VmaProt::WRITE), Err(NtStatus::InvalidParameter));
}

#[test]
fn section_offsets_use_windows_allocation_granularity() {
    assert!(section_offset_admitted(0));
    assert!(section_offset_admitted(ALLOCATION_GRANULARITY));
    assert!(!section_offset_admitted(PAGE as u64));
    assert!(!section_offset_admitted(ALLOCATION_GRANULARITY - PAGE as u64));
}

#[test]
fn protection_ranges_round_outward_and_reject_overflow() {
    let (base, size) = normalize_protection_range(0x4000_0001, 0x1).unwrap();
    assert_eq!(base.as_u64(), 0x4000_0000);
    assert_eq!(size, PAGE);
    let (base, size) = normalize_protection_range(0x4000_0fff, 2).unwrap();
    assert_eq!(base.as_u64(), 0x4000_0000);
    assert_eq!(size, PAGE * 2);
    assert_eq!(normalize_protection_range(u64::MAX - 1, 2), Err(NtStatus::InvalidParameter));
}

#[test]
fn allocation_ranges_round_outward_and_preserve_null_hint() {
    let (base, size) = normalize_allocation_range(Some(0x4000_0001), 1, false).unwrap();
    assert_eq!(base.unwrap().as_u64(), 0x4000_0000);
    assert_eq!(size, PAGE);
    let (base, size) = normalize_allocation_range(None, 1, false).unwrap();
    assert_eq!(base, None);
    assert_eq!(size, PAGE);
    assert_eq!(normalize_allocation_range(Some(u64::MAX - 1), 2, false), Err(NtStatus::InvalidParameter));
}

#[test]
fn free_query_stops_at_the_next_mapping() {
    let as_ = AddressSpace::new(0x20_000).unwrap();
    let _ = allocate(&as_, Some(UserVirtAddr::new(0x4000_2000).unwrap()), PAGE, VmaProt::READ, true).unwrap();
    let q = query_free(&as_, UserVirtAddr::new(0x4000_0001).unwrap()).unwrap();
    assert_eq!(q.base.as_u64(), 0x4000_0000);
    assert_eq!(q.size, PAGE * 2);
    assert_eq!(q.allocation_base.as_u64(), 0);
}

#[test]
fn reserved_allocation_is_visible_without_being_committed() {
    let as_ = AddressSpace::new(0x20_000).unwrap();
    let a = allocate(&as_, Some(UserVirtAddr::new(0x4000_0000).unwrap()), PAGE * 2, VmaProt::READ | VmaProt::WRITE, false).unwrap();
    let q = query(&as_, a.base).unwrap();
    assert!(!q.committed);
    assert_eq!(q.protection, VmaProt::empty());
    assert_eq!((q.may_protection, q.allocation_word), (VmaProt::READ | VmaProt::WRITE | VmaProt::EXEC, 0x04));
    assert_eq!(free(&as_, a), NtStatus::Success);
}

#[test]
fn null_base_commit_creates_a_committed_region() {
    let as_ = AddressSpace::new(0x20_000).unwrap();
    let a = allocate_or_commit(&as_, None, PAGE * 2, VmaProt::READ | VmaProt::WRITE).unwrap();
    let q = query(&as_, a.base).unwrap();
    assert_eq!(q.base, a.base);
    assert_eq!(q.size, PAGE * 2);
    assert!(q.committed);
    assert_eq!(q.protection, VmaProt::READ | VmaProt::WRITE);
    assert_eq!(free(&as_, a), NtStatus::Success);
}

#[test]
fn supplied_base_commit_promotes_only_the_requested_reserved_range() {
    let as_ = AddressSpace::new(0x20_000).unwrap();
    let reserved = allocate(&as_, Some(UserVirtAddr::new(0x4000_0000).unwrap()),
        PAGE * 3, VmaProt::READ | VmaProt::WRITE, false).unwrap();
    let committed = allocate_or_commit(&as_, Some(UserVirtAddr::new(0x4000_1000).unwrap()),
        PAGE, VmaProt::READ).unwrap();
    assert!(query(&as_, committed.base).unwrap().committed);
    assert!(!query(&as_, reserved.base).unwrap().committed);
    assert!(query(&as_, UserVirtAddr::new(0x4000_2000).unwrap()).unwrap().committed == false);
    assert_eq!(free(&as_, committed), NtStatus::Success);
    assert_eq!(free(&as_, NtAllocation { base: reserved.base, size: PAGE,
        protection: VmaProt::empty(), reserved: true }), NtStatus::Success);
    assert_eq!(free(&as_, NtAllocation { base: UserVirtAddr::new(0x4000_2000).unwrap(),
        size: PAGE, protection: VmaProt::empty(), reserved: true }), NtStatus::Success);
}


/// The runtime's process heap is created with one reservation followed by
/// a commit of the whole reservation at the address the reservation
/// returned. Both calls carry the same size and the same page protection,
/// and the commit supplies the base the reserve handed back.
#[test]
fn a_reservation_can_be_committed_whole_at_the_address_it_returned() {
    const REGION: usize = 0x1_0000;
    let as_ = AddressSpace::new(0x40_000).unwrap();
    let protection = PageProtection::from_word(0x04).unwrap();
    let reserved = allocate_with_write_watch(&as_, None, REGION, protection, false, false)
        .expect("a growable heap reserves its region before committing any of it");
    assert!(reserved.reserved);
    let committed = allocate_or_commit(&as_, Some(reserved.base), REGION, protection.prot)
        .expect("the whole reservation commits at the base the reservation returned");
    assert_eq!(committed.base, reserved.base, "a commit never relocates its reservation");
    assert_eq!(committed.size, REGION);
    assert!(!committed.reserved);
    assert_eq!(query(&as_, reserved.base).unwrap().protection, protection.prot);
}


/// Native code recovers a region's base by rounding an interior address
/// down to the allocation granularity, so every base the kernel chooses
/// must sit on that granule. A neighbour whose extent is not a whole
/// number of granules is what exposes a page-granular placement.
#[test]
fn a_base_the_kernel_chooses_starts_on_the_allocation_granularity() {
    let as_ = AddressSpace::new(0x400_000).unwrap();
    let protection = VmaProt::READ | VmaProt::WRITE;
    let odd = allocate(&as_, None, 0x3000, protection, true).expect("a neighbour of three pages");
    let region = allocate(&as_, None, 0x2_0000, protection, true).expect("a region placed after it");
    assert_ne!(region.base, odd.base);
    assert_eq!(region.base.as_u64() & (ALLOCATION_GRANULARITY - 1), 0,
        "a chosen base off the granule makes the recovered base name memory outside the region");
    let interior = UserVirtAddr::new(region.base.as_u64() + 0xd038).unwrap();
    let recovered = interior.as_u64() & !(ALLOCATION_GRANULARITY - 1);
    assert_eq!(recovered, region.base.as_u64());
    assert!(as_.find_vma(UserVirtAddr::new(recovered).unwrap()).is_some(),
        "the recovered base must be mapped, which is what the faulting read needed");
}

/// The same rule for a reservation the caller places itself: the base
/// rounds down to the granule and the range lengthens to cover it, while
/// a commit inside an existing reservation rounds to a page.
#[test]
fn a_reserving_base_rounds_down_to_the_granule_and_a_commit_to_a_page() {
    let raw = 0x4000_0000 + ALLOCATION_GRANULARITY + 0x1234;
    let (base, size) = normalize_allocation_range(Some(raw), 0x10, true).unwrap();
    assert_eq!(base.unwrap().as_u64(), raw & !(ALLOCATION_GRANULARITY - 1));
    assert_eq!(size as u64, (raw + 0x10 + PAGE as u64 - 1 & !(PAGE as u64 - 1)) - (raw & !(ALLOCATION_GRANULARITY - 1)));
    let (base, size) = normalize_allocation_range(Some(raw), 0x10, false).unwrap();
    assert_eq!(base.unwrap().as_u64(), raw & !(PAGE as u64 - 1));
    assert_eq!(size, PAGE);
}

/// The record a basic query copies out: every field at the offset the
/// caller reads it from, the padding word after the allocation protection
/// left zero, and the allocation protection carrying the region's widest
/// protection rather than whatever the last reprotect left behind.
#[test]
fn the_basic_record_places_every_field_where_a_64_bit_query_reads_it() {
    let info = NtMemoryInfo {
        base: UserVirtAddr::new(0x4000_1000).unwrap(), allocation_base: UserVirtAddr::new(0x4000_0000).unwrap(),
        size: 0x3000, protection: VmaProt::READ, may_protection: VmaProt::READ | VmaProt::WRITE | VmaProt::EXEC,
        committed: true, mapped_view: true, image_view: true, protect_word: 0x02, allocation_word: 0x40,
    };
    let bytes = encode_basic_information(&info);
    assert_eq!(bytes.len(), BASIC_MEMORY_INFORMATION_BYTES);
    assert_eq!(u64::from_le_bytes(bytes[0..8].try_into().unwrap()), 0x4000_1000);
    assert_eq!(u64::from_le_bytes(bytes[8..16].try_into().unwrap()), 0x4000_0000);
    assert_eq!(u32::from_le_bytes(bytes[16..20].try_into().unwrap()), 0x40, "the allocation protection is the widest the region carries");
    assert_eq!(u32::from_le_bytes(bytes[20..24].try_into().unwrap()), 0, "the word after it is padding");
    assert_eq!(u64::from_le_bytes(bytes[24..32].try_into().unwrap()), 0x3000);
    assert_eq!(u32::from_le_bytes(bytes[32..36].try_into().unwrap()), 0x1000);
    assert_eq!(u32::from_le_bytes(bytes[36..40].try_into().unwrap()), 0x02);
    assert_eq!(u32::from_le_bytes(bytes[40..44].try_into().unwrap()), 0x0100_0000, "a view of an image is an image region");
}

#[test]
fn the_region_record_reports_extent_protection_and_commit_size() {
    let info = NtMemoryInfo {
        base: UserVirtAddr::new(0x4000_1000).unwrap(), allocation_base: UserVirtAddr::new(0x4000_0000).unwrap(),
        size: 0x3000, protection: VmaProt::READ, may_protection: VmaProt::READ | VmaProt::WRITE,
        committed: true, mapped_view: false, image_view: false, protect_word: 0x02, allocation_word: 0x04,
    };
    let bytes = encode_region_information(&info);
    assert_eq!(bytes.len(), REGION_INFORMATION_BYTES);
    assert_eq!(u64::from_le_bytes(bytes[0..8].try_into().unwrap()), 0x4000_0000);
    assert_eq!(u32::from_le_bytes(bytes[8..12].try_into().unwrap()), 0x04);
    assert_eq!(u32::from_le_bytes(bytes[12..16].try_into().unwrap()), 0);
    assert_eq!(u64::from_le_bytes(bytes[16..24].try_into().unwrap()), 0x3000);
    assert_eq!(u64::from_le_bytes(bytes[24..32].try_into().unwrap()), 0x3000);
    let reserved = encode_region_information(&NtMemoryInfo { committed: false, ..info });
    assert_eq!(u64::from_le_bytes(reserved[24..32].try_into().unwrap()), 0);
}

/// A mapped image, a mapped data section and a private allocation are
/// three different kinds of region, and native code that walks modules
/// selects on exactly that word.
#[test]
fn an_image_view_a_data_view_and_a_private_region_report_three_kinds() {
    let base = NtMemoryInfo {
        base: UserVirtAddr::new(0x4000_0000).unwrap(), allocation_base: UserVirtAddr::new(0x4000_0000).unwrap(),
        size: PAGE, protection: VmaProt::READ, may_protection: VmaProt::READ,
        committed: true, mapped_view: false, image_view: false, protect_word: 0x02, allocation_word: 0x02,
    };
    let kind = |info: &NtMemoryInfo| u32::from_le_bytes(encode_basic_information(info)[40..44].try_into().unwrap());
    assert_eq!(kind(&base), 0x0002_0000);
    assert_eq!(kind(&NtMemoryInfo { mapped_view: true, ..base }), 0x0004_0000);
    assert_eq!(kind(&NtMemoryInfo { mapped_view: true, image_view: true, ..base }), 0x0100_0000);
}

/// A reserved region reports no page protection, and a free one reports
/// neither an allocation base, an allocation protection, nor a kind.
#[test]
fn reserved_and_free_regions_report_no_page_protection() {
    let reserved = NtMemoryInfo {
        base: UserVirtAddr::new(0x4000_0000).unwrap(), allocation_base: UserVirtAddr::new(0x4000_0000).unwrap(),
        size: PAGE, protection: VmaProt::empty(), may_protection: VmaProt::READ | VmaProt::WRITE,
        committed: false, mapped_view: false, image_view: false, protect_word: 0x01, allocation_word: 0x04,
    };
    let bytes = encode_basic_information(&reserved);
    assert_eq!(u32::from_le_bytes(bytes[32..36].try_into().unwrap()), 0x2000);
    assert_eq!(u32::from_le_bytes(bytes[36..40].try_into().unwrap()), 0, "a page that is not committed carries no protection");
    assert_eq!(u32::from_le_bytes(bytes[16..20].try_into().unwrap()), 0x04);
    let free = NtMemoryInfo { allocation_base: UserVirtAddr::new(0).unwrap(), ..reserved };
    let bytes = encode_basic_information(&free);
    assert_eq!(u32::from_le_bytes(bytes[32..36].try_into().unwrap()), 0x1_0000);
    assert_eq!(u32::from_le_bytes(bytes[16..20].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(bytes[40..44].try_into().unwrap()), 0);
}

/// A query of a placed region reports the kind its flags carry, which is
/// what the encoder reads. A section view and a write-watch allocation
/// are distinct states: a marker shared between them makes every image
/// view answer as watched and every watched allocation as a view.
#[test]
fn a_section_view_and_a_write_watch_allocation_are_distinguishable() {
    let as_ = AddressSpace::new(0x40_000).unwrap();
    let watched = allocate_with_write_watch(&as_, None, PAGE, PageProtection::from_word(0x04).unwrap(), true, true).unwrap();
    let info = query(&as_, watched.base).unwrap();
    assert!(!info.mapped_view, "a private write-watch allocation is not a section view");
    assert!(!info.image_view);
    assert_eq!(u32::from_le_bytes(encode_basic_information(&info)[40..44].try_into().unwrap()), 0x0002_0000);
}

/// The loader reprotects a mapped image section by section while it
/// relocates. Those spans are separate VMAs because they carry separate
/// protections, so a range bounded by the VMA the base lands in refuses
/// exactly the calls the relocation makes; the bound is the region.
#[test]
fn a_protect_may_cross_protection_splits_inside_one_region_but_not_leave_it() {
    let as_ = AddressSpace::new(0x40_000).unwrap();
    let origin = UserVirtAddr::new(0x4000_0000).unwrap();
    let view = allocate(&as_, Some(origin), PAGE * 4, VmaProt::READ | VmaProt::WRITE | VmaProt::EXEC, true).unwrap();
    assert!(as_.set_mapping_origin(view.base, vmm::NtProtect::NONE));
    let second = UserVirtAddr::new(origin.as_u64() + PAGE as u64).unwrap();
    // Split the region into three VMAs, as installing per-section
    // protections over an image view does.
    protect(&as_, second, PAGE, VmaProt::READ | VmaProt::EXEC).unwrap();
    assert!(as_.vma_count() >= 3, "the region is split into distinct protections");
    // The relocation's reprotect covers spans on both sides of a split.
    assert_eq!(protect(&as_, origin, PAGE * 3, VmaProt::READ | VmaProt::WRITE).unwrap(), VmaProt::READ | VmaProt::WRITE | VmaProt::EXEC);
    assert_eq!(query(&as_, second).unwrap().protection, VmaProt::READ | VmaProt::WRITE);
    // A range that leaves the region is still refused.
    assert_eq!(protect(&as_, origin, PAGE * 5, VmaProt::READ), Err(NtStatus::InvalidParameter));
}

#[test]
fn query_keeps_section_view_origin_after_protection_split() {
    let as_ = AddressSpace::new(0x20_000).unwrap();
    let origin = UserVirtAddr::new(0x4000_0000).unwrap();
    let a = allocate(&as_, Some(origin), PAGE * 3, VmaProt::READ | VmaProt::WRITE, true).unwrap();
    assert!(as_.set_mapping_origin(a.base, vmm::NtProtect::both(0x04)));
    let middle = UserVirtAddr::new(origin.as_u64() + PAGE as u64).unwrap();
    assert_eq!(protect(&as_, middle, PAGE, VmaProt::READ).unwrap(), VmaProt::READ | VmaProt::WRITE);
    let q = query(&as_, middle).unwrap();
    assert_eq!(q.allocation_base, origin);
    assert_eq!(q.protection, VmaProt::READ);
    assert_eq!((q.protect_word, q.allocation_word), (0x02, 0x04), "a reprotect never narrows the region's allocation protection");
}

mod release;
mod commit;
mod request;
mod placement;
mod protection;
mod placeholder;
