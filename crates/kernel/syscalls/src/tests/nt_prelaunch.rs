use super::admitted;
use syscall::nt::NtObjectCall;
use syscall::UserPtr;

fn create() -> NtObjectCall {
    NtObjectCall::CreateEvent { handle: UserPtr::new(0x1000).unwrap(), desired_access: 0x1f0003, attributes: 0x2000, event_type: 0, initial_state: 0 }
}

/// The bootstrap sequence a launcher runs before its handoff: named create,
/// plain wait, close.
#[test]
fn pre_image_launcher_gets_the_boot_event_sequence() {
    assert!(admitted(false, &create(), true));
    assert!(admitted(false, &NtObjectCall::WaitEvent { handle: 4, alertable: 0, timeout: None }, false));
    assert!(admitted(false, &NtObjectCall::Close { handle: 4 }, false));
}

#[test]
fn pre_image_launcher_gets_nothing_else() {
    assert!(!admitted(false, &create(), false), "an unnamed event has no use before the handoff");
    assert!(!admitted(false, &NtObjectCall::WaitEvent { handle: 4, alertable: 1, timeout: None }, false));
    assert!(!admitted(false, &NtObjectCall::SetEvent { handle: 4, previous: None }, false));
    assert!(!admitted(false, &NtObjectCall::ResetEvent { handle: 4, previous: None }, false));
    assert!(!admitted(false, &NtObjectCall::WaitMultiple { count: 1, handles: UserPtr::new(0x1000).unwrap(), wait_type: 1, alertable: 0, timeout: None }, false));
}

#[test]
fn nt_process_gets_every_object_service() {
    assert!(admitted(true, &create(), false));
    assert!(admitted(true, &NtObjectCall::SetEvent { handle: 4, previous: None }, false));
    assert!(admitted(true, &NtObjectCall::WaitEvent { handle: 4, alertable: 1, timeout: None }, false));
}
