//! Allocation admission, checked against the observable contract of the
//! allocation service: refusal statuses and their order, the zero-bits address
//! limit, and the operation each type selects.
use super::*;
use super::super::request::*;

const NOACCESS: u32 = 0x01;
const RW: u32 = 0x04;

#[test]
fn zero_bits_limit_counts_leading_bits_below_32_and_reads_a_mask_above() {
    assert_eq!(zero_bits_limit(0), 0);
    assert_eq!(zero_bits_limit(1), 0x7fff_ffff);
    assert_eq!(zero_bits_limit(2), 0x3fff_ffff);
    assert_eq!(zero_bits_limit(20), 0xfff, "below the lowest user address: nothing fits");
    assert_eq!(zero_bits_limit(21), 0x7ff);
    // Only the leading zeros of a mask matter.
    assert_eq!(zero_bits_limit(0x1aaa_aaaa), 0x1fff_ffff);
    assert_eq!(zero_bits_limit(0x7fff_ffff_ffff), 0x7fff_ffff_ffff);
}

#[test]
fn refusals_follow_the_service_order() {
    let rr = MEM_RESERVE | MEM_COMMIT;
    assert_eq!(admit(0, 0, 0, rr, RW, false), Err(AllocRefusal::InvalidParameter), "size 0");
    assert_eq!(admit(22, 0, 0x1000, rr, RW, false), Err(AllocRefusal::InvalidParameter3));
    assert_eq!(admit(31, 0, 0x1000, rr, RW, false), Err(AllocRefusal::InvalidParameter3));
    assert_eq!(admit(33, 0, 0x1000, rr, RW, false), Err(AllocRefusal::InvalidParameter3));
    assert_eq!(admit(0xfffe, 0, 0x1000, rr, RW, false), Err(AllocRefusal::InvalidParameter3));
    assert!(admit(21, 0, 0x1000, rr, RW, false).is_ok(), "21 is admitted and fails at placement");
    assert!(admit(32, 0, 0x1000, rr, RW, false).is_ok());
    // Size 0 is named before zero bits.
    assert_eq!(admit(22, 0, 0, rr, RW, false), Err(AllocRefusal::InvalidParameter));
    // A page-rounded view type is not an allocation type.
    assert_eq!(admit(0, 0x10_0000, 0x1000, rr | 0x4000_0000, RW, false), Err(AllocRefusal::InvalidParameter));
    // Placeholder bits belong to the extended service only.
    assert_eq!(admit(0, 0, 0x10000, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, NOACCESS, false), Err(AllocRefusal::InvalidParameter));
    assert!(admit(0, 0, 0x10000, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, NOACCESS, true).is_ok());
    assert_eq!(admit(0, 0, 0x10000, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, RW, true), Err(AllocRefusal::InvalidParameter));
    assert_eq!(admit(0, 0x10_0000, 0x10000, MEM_COMMIT | MEM_REPLACE_PLACEHOLDER, RW, true), Err(AllocRefusal::InvalidParameter));
    assert_eq!(admit(0, 0, 0x1000, MEM_TOP_DOWN, RW, false), Err(AllocRefusal::InvalidParameter), "no commit, reserve or reset");
    assert_eq!(admit(0, 0, 0x20_0000, MEM_RESERVE | MEM_COMMIT | MEM_LARGE_PAGES, RW, false), Err(AllocRefusal::PrivilegeNotHeld));
    assert_eq!(admit(0, 0, 0x1000, MEM_RESERVE | MEM_COMMIT | MEM_LARGE_PAGES, RW, false), Err(AllocRefusal::InvalidParameter));
    assert_eq!(admit(0, 0, 0x1000, MEM_COMMIT | MEM_PHYSICAL, RW, false), Err(AllocRefusal::InvalidParameter));
}

#[test]
fn supplied_bases_below_the_first_granule_or_past_user_space_are_invalid() {
    let rr = MEM_RESERVE | MEM_COMMIT;
    assert_eq!(admit(0, 0xffff, 0x1000, rr, RW, false), Err(AllocRefusal::InvalidParameter));
    let top = hal::USER_VA_END;
    assert_eq!(admit(0, top, 0x1000, rr, RW, false), Err(AllocRefusal::InvalidParameter));
    // A range that starts inside user space and ends past it.
    assert_eq!(admit(0, top - ALLOCATION_GRANULARITY, 2 * ALLOCATION_GRANULARITY, rr, RW, false), Err(AllocRefusal::InvalidParameter));
    assert_eq!(admit(0, u64::MAX - 0xfff, 0x2000, rr, RW, false), Err(AllocRefusal::InvalidParameter));
    assert!(admit(0, top - ALLOCATION_GRANULARITY, ALLOCATION_GRANULARITY, rr, RW, false).is_ok());
}

#[test]
fn type_and_base_select_the_operation() {
    let r = admit(0, 0x4000_1fff, 2, MEM_RESERVE, RW, false).unwrap();
    assert_eq!(r.op, AllocOp::Region { base: Some(0x4000_0000), committed: false, top_down: false, write_watch: false, placeholder: false, replace_placeholder: false });
    assert_eq!(r.size, 0x3000, "the end rounds up to the page past the base rounded down to the granule");
    let c = admit(0, 0x4000_1fff, 2, MEM_COMMIT, RW, false).unwrap();
    assert_eq!((c.op, c.size), (AllocOp::Commit { base: 0x4000_1000 }, 0x2000));
    let z = admit(0, 0x4000_1000, 0x1000, MEM_RESET, NOACCESS, false).unwrap();
    assert_eq!(z.op, AllocOp::Reset { base: 0x4000_1000 });
    let n = admit(1, 0, 0x1000, MEM_COMMIT | MEM_TOP_DOWN, RW, false).unwrap();
    assert!(matches!(n.op, AllocOp::Region { base: None, committed: true, top_down: true, .. }));
    assert_eq!(n.limit, 0x7fff_ffff);
    assert_eq!(admit(12, 0x4000_1000, 0x1000, MEM_RESERVE | MEM_COMMIT, RW, false).unwrap().limit, 0, "a supplied base is not limited");
}

#[test]
fn allocation_under_zero_bits_lands_below_the_limit() {
    let as_ = AddressSpace::new(0x20_000).unwrap();
    // A region the kernel places without a limit lands where the common
    // VMM's search puts it; one with a limit lands at or below the limit.
    for zero_bits in 1..=14u64 {
        let req = admit(zero_bits, 0, 0x1000, MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN, RW, false).unwrap();
        let a = allocate_virtual(&as_, req, VmaProt::READ | VmaProt::WRITE).unwrap();
        assert_eq!(a.base.as_u64() >> (32 - zero_bits), 0, "zero bits {zero_bits}: {:#x}", a.base.as_u64());
        assert_eq!(a.base.as_u64() % ALLOCATION_GRANULARITY, 0);
        assert_eq!(free(&as_, a), NtStatus::Success);
    }
    for zero_bits in [16u64, 20, 21] {
        let req = admit(zero_bits, 0, 0x1000, MEM_RESERVE | MEM_COMMIT, RW, false).unwrap();
        assert_eq!(allocate_virtual(&as_, req, VmaProt::READ | VmaProt::WRITE), Err(NtStatus::NoMemory), "zero bits {zero_bits}");
    }
}

#[test]
fn protect_names_reserved_pages_not_committed_and_foreign_ranges_invalid() {
    let as_ = AddressSpace::new(0x20_000).unwrap();
    let rw = VmaProt::READ | VmaProt::WRITE;
    let req = admit(0, 0x4000_0000, 0xfffc, MEM_RESERVE, RW, false).unwrap();
    let a = allocate_virtual(&as_, req, rw).unwrap();
    assert_eq!(protect_virtual(&as_, a.base, 0x10000, rw), Err(NtStatus::NotCommitted));
    let commit = admit(0, 0x4000_0000, 0x1000, MEM_COMMIT, RW, false).unwrap();
    allocate_virtual(&as_, commit, rw).unwrap();
    assert_eq!(protect_virtual(&as_, a.base, 0x10000, VmaProt::READ), Err(NtStatus::NotCommitted), "partly committed");
    assert_eq!(protect_virtual(&as_, a.base, 0x1000, VmaProt::READ), Ok(rw));
    assert_eq!(protect_virtual(&as_, a.base, 0x11000, VmaProt::READ), Err(NtStatus::InvalidParameter), "past the region");
    assert_eq!(protect_virtual(&as_, UserVirtAddr::new(0x5000_0000).unwrap(), 0x1000, VmaProt::READ), Err(NtStatus::InvalidParameter), "no region");
}

#[test]
fn reset_names_one_region_and_keeps_its_state() {
    let as_ = AddressSpace::new(0x20_000).unwrap();
    let req = admit(0, 0x4000_0000, 0x10000, MEM_RESERVE, RW, false).unwrap();
    allocate_virtual(&as_, req, VmaProt::READ | VmaProt::WRITE).unwrap();
    allocate_virtual(&as_, admit(0, 0x4000_0000, 0x1000, MEM_COMMIT, RW, false).unwrap(), VmaProt::READ | VmaProt::WRITE).unwrap();
    let ok = allocate_virtual(&as_, admit(0, 0x4000_1000, 0x1000, MEM_RESET, NOACCESS, false).unwrap(), VmaProt::empty()).unwrap();
    assert_eq!((ok.base.as_u64(), ok.size), (0x4000_1000, 0x1000));
    assert!(!query(&as_, ok.base).unwrap().committed, "a reset never commits");
    assert!(query(&as_, UserVirtAddr::new(0x4000_0000).unwrap()).unwrap().committed);
    assert_eq!(allocate_virtual(&as_, admit(0, 0x4000_f000, 0x2000, MEM_RESET, NOACCESS, false).unwrap(), VmaProt::empty()), Err(NtStatus::NotMapped));
    assert_eq!(allocate_virtual(&as_, admit(0, 0x5000_0000, 0x1000, MEM_RESET, NOACCESS, false).unwrap(), VmaProt::empty()), Err(NtStatus::NotMapped));
}
