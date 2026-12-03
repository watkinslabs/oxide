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

#[test]
fn a_wait_any_reports_the_satisfied_slot_from_zero() {
    assert_eq!(satisfied(0, false), 0);
    assert_eq!(satisfied(3, false), 3);
    assert_eq!(satisfied(63, false), 63);
}

#[test]
fn an_abandoned_acquisition_reports_the_abandoned_range() {
    assert_eq!(satisfied(0, true), 0x80);
    assert_eq!(satisfied(5, true), 0x85);
}

#[test]
fn an_abandoned_mutant_is_reported_once_to_its_acquirer() {
    let object = sched::nt_object::NtObject::new_mutant(1, Some(41));
    sched::nt_object::abandon_owned_mutants(41);
    assert!(!took_abandoned(&object, 42), "reported before any acquisition");
    assert!(object.try_wait_for(42));
    assert!(took_abandoned(&object, 42));
    assert!(!took_abandoned(&object, 42));
    assert!(!took_abandoned(&sched::nt_object::NtObject::new_event(2, true, true), 42));
}

#[test]
fn a_console_handle_is_waitable_through_its_sync_event() {
    use sched::nt_object::{condrv::ConDrvObject, NtEvent, NtObject};
    assert!(object_waitable(&NtObject::new_condrv(1, ConDrvObject::Input, Some(NtEvent::new_shared(true, false)))));
    assert!(!object_waitable(&NtObject::new_condrv(2, ConDrvObject::Connection, None)));
    assert!(!object_waitable(&NtObject::new(NtObjectType::Device, 3)), "a device without a sync is not a wait target");
}

/// A driver host waits on its device manager beside its stop event; a
/// refused wait leaves the host's request pump spinning (KI-1433).
#[test]
fn a_device_manager_is_waitable_and_an_irp_handle_is_not() {
    use sched::nt_object::driver::NtDeviceManager;
    assert!(object_waitable(&NtDeviceManager::create_object()));
    assert!(!object_waitable(&sched::nt_object::NtObject::new(NtObjectType::IoRequest, 1)));
}
