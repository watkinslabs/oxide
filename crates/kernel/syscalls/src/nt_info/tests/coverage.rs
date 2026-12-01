extern crate alloc;
use alloc::vec::Vec;
use crate::nt_info::contract::Class;
use crate::nt_info::{process_query, process_set, system_query, system_set, thread_query, thread_set};

/// Reference classes with no decided contract: no class-table entry at all.
fn undecided<R>(reference: &[u32], class: impl Fn(u32) -> Option<Class<R>>) -> Vec<u32> {
    let mut out: Vec<u32> = reference.iter().copied().filter(|c| class(*c).is_none()).collect();
    out.sort_unstable();
    out
}

fn sorted(list: &[u32]) -> Vec<u32> { let mut out = list.to_vec(); out.sort_unstable(); out }

#[test]
fn every_reference_process_query_class_is_decided() {
    assert_eq!(undecided(process_query::REFERENCE, process_query::class), sorted(process_query::UNDECIDED));
    for class in process_query::EXTENSIONS { assert!(process_query::class(*class).is_some()); }
}

#[test]
fn every_reference_process_set_class_is_decided() {
    assert_eq!(undecided(process_set::REFERENCE, process_set::class), sorted(process_set::UNDECIDED));
}

#[test]
fn every_reference_thread_query_class_is_decided() {
    assert_eq!(undecided(thread_query::REFERENCE, thread_query::class), sorted(thread_query::UNDECIDED));
}

#[test]
fn every_reference_thread_set_class_is_decided() {
    assert_eq!(undecided(thread_set::REFERENCE, thread_set::class), sorted(thread_set::UNDECIDED));
}

#[test]
fn every_reference_system_query_class_is_decided() {
    assert_eq!(undecided(system_query::REFERENCE, system_query::class), sorted(system_query::UNDECIDED));
    let missing: Vec<u32> = system_query::EX_REFERENCE.iter().copied().filter(|c| system_query::ex_class(*c).is_none()).collect();
    assert_eq!(missing, Vec::<u32>::new());
}

#[test]
fn system_set_accepts_every_class_as_the_reference_does() {
    for class in [0u32, 28, 1000, u32::MAX] {
        assert_eq!(system_set::class(class), system_set::Decision::Accept(0));
    }
}

#[test]
fn unnamed_classes_answer_each_service_default() {
    assert!(process_query::class(117).is_none());
    assert_eq!(process_query::DEFAULT_STATUS, 0xc000_0003);
    assert!(process_set::class(117).is_none());
    assert_eq!(process_set::DEFAULT_STATUS, 0xc000_0002);
    assert!(thread_query::class(59).is_none());
    assert_eq!(thread_query::DEFAULT_STATUS, 0xc000_0002);
    assert!(thread_set::class(59).is_none());
    assert_eq!(thread_set::DEFAULT_STATUS, 0xc000_0002);
    assert!(system_query::class(252).is_none());
    assert_eq!(system_query::DEFAULT_STATUS, 0xc000_0003);
    assert!(system_query::ex_class(0).is_none());
    assert_eq!(system_query::EX_DEFAULT_STATUS, 0xc000_0002);
}
