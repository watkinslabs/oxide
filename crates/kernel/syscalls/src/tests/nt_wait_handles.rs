use super::*;

#[test]
fn handle_slots_are_pointer_sized() {
    assert_eq!(slot_address(0x1000, 0), Some(0x1000));
    assert_eq!(slot_address(0x1000, 1), Some(0x1008));
    assert_eq!(slot_address(0x1000, 63), Some(0x1000 + 63 * 8));
    assert_eq!(slot_address(u64::MAX - 7, 1), None);
}

#[test]
fn process_and_thread_objects_are_multi_waitable() {
    for kind in [NtObjectType::Event, NtObjectType::Semaphore, NtObjectType::Mutant,
                 NtObjectType::Timer, NtObjectType::Process, NtObjectType::Thread, NtObjectType::Job] {
        assert!(multi_waitable(kind), "{kind:?}");
    }
    for kind in [NtObjectType::File, NtObjectType::Section, NtObjectType::Key, NtObjectType::Token] {
        assert!(!multi_waitable(kind), "{kind:?}");
    }
}
