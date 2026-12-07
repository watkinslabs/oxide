//! Commit inside one allocation, as the reference commits inside one view:
//! any mix of reserved and committed pages, however split, takes the
//! protection; a gap or a range past the allocation names no view.
use super::*;
use super::super::commit::{plan, Segment, Step};

const BASE: u64 = 0x4000_0000;
const P: u64 = PAGE as u64;

fn segment(start: u64, end: u64, reserved: bool) -> Segment { Segment { start, end, reserved, origin: Some(BASE), view: false, free_placeholder: false } }

#[test]
fn plan_commits_reserved_pages_and_reprotects_committed_ones_across_splits() {
    let segments = [segment(BASE, BASE + P, false), segment(BASE + P, BASE + 3 * P, true), segment(BASE + 3 * P, BASE + 4 * P, false)];
    assert_eq!(plan(BASE, BASE + 4 * P, &segments).unwrap(), [Step::Protect { start: BASE, end: BASE + P },
        Step::Commit { start: BASE + P, end: BASE + 3 * P }, Step::Protect { start: BASE + 3 * P, end: BASE + 4 * P }]);
    // A range inside one committed piece only reprotects it.
    assert_eq!(plan(BASE, BASE + P, &segments).unwrap(), [Step::Protect { start: BASE, end: BASE + P }]);
}

#[test]
fn plan_refuses_gaps_foreign_allocations_and_committed_views() {
    let gap = [segment(BASE, BASE + P, true), segment(BASE + 2 * P, BASE + 3 * P, true)];
    assert_eq!(plan(BASE, BASE + 3 * P, &gap), Err(NtStatus::NotMapped));
    let other = [segment(BASE, BASE + P, true), Segment { origin: Some(BASE + P), ..segment(BASE + P, BASE + 2 * P, true) }];
    assert_eq!(plan(BASE, BASE + 2 * P, &other), Err(NtStatus::NotMapped));
    assert_eq!(plan(BASE, BASE + 2 * P, &[segment(BASE, BASE + P, true)]), Err(NtStatus::NotMapped), "past the allocation's end");
    assert_eq!(plan(BASE, BASE + P, &[]), Err(NtStatus::NotMapped));
    assert_eq!(plan(BASE, BASE + P, &[Segment { origin: None, ..segment(BASE, BASE + P, false) }]), Err(NtStatus::NotMapped), "not an NT allocation");
    let view = Segment { view: true, ..segment(BASE, BASE + P, false) };
    assert_eq!(plan(BASE, BASE + P, &[view]), Err(NtStatus::AlreadyCommitted));
    assert_eq!(plan(BASE, BASE + P, &[Segment { reserved: true, ..view }]).unwrap(), [Step::Commit { start: BASE, end: BASE + P }]);
}

/// Through the address space: committing a range that is partly committed
/// already succeeds and leaves every page committed with the protection.
#[test]
fn commit_over_committed_and_reserved_pages_of_one_allocation_succeeds() {
    let as_ = AddressSpace::new(0x20_000).unwrap();
    let rw = VmaProt::READ | VmaProt::WRITE;
    let reserved = allocate(&as_, Some(UserVirtAddr::new(BASE).unwrap()), PAGE * 4, rw, false).unwrap();
    allocate_or_commit(&as_, Some(UserVirtAddr::new(BASE + P).unwrap()), PAGE, rw).unwrap();
    let whole = allocate_or_commit(&as_, Some(reserved.base), PAGE * 4, rw).expect("a commit spanning committed pages succeeds");
    assert_eq!((whole.base, whole.size), (reserved.base, PAGE * 4));
    for page in 0..4 { let q = query(&as_, UserVirtAddr::new(BASE + page * P).unwrap()).unwrap(); assert!(q.committed && q.protection == rw, "page {page}"); }
    // Committing committed pages again is not an error either.
    assert!(allocate_or_commit(&as_, Some(UserVirtAddr::new(BASE + P).unwrap()), PAGE * 2, VmaProt::READ).is_ok());
    assert_eq!(allocate_or_commit(&as_, Some(UserVirtAddr::new(BASE + 3 * P).unwrap()), PAGE * 2, rw).map(|_| ()), Err(NtStatus::NotMapped));
}
