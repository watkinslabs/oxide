//! An IRP holds its requesting thread (`31gi§4`): the host opens the
//! requester by client id while dispatching, after that thread exited and
//! was reaped; the id stops resolving once the IRP is freed.

use super::*;
use crate::registry;

const CLIENT_TID: u32 = 0x0b39_1401;
const LINUX_TID: u32 = 0x0b39_1402;

#[test]
fn a_reaped_requester_opens_by_id_until_its_irp_is_freed() {
    let _guard = crate::tests::common::registry_test_lock();
    let rig = rig();
    let device = rig.device("\\Device\\B3914Requester");
    let client = task(CLIENT_TID);
    client.set_nt_personality(true);
    registry::insert(&client);
    let requester = NtDeviceManager::requester(&client).expect("published thread");
    let _file = NtDeviceManager::open(&device, 1, 0, 0, Some(requester));
    let weak = Arc::downgrade(&client);
    registry::mark_reaped(&client);
    drop(client);

    let (_, next, tid, ..) = request(rig.pump(idle()));
    assert_eq!(tid, CLIENT_TID, "the IRP names its requester, not the host");
    assert!(registry::lookup(CLIENT_TID).is_none(), "reaped: gone from the process table");
    let opened = registry::lookup_client_id(CLIENT_TID).expect("client id of a referenced thread resolves");
    assert!(core::ptr::eq(Arc::as_ptr(&opened), weak.as_ptr()));
    drop(opened);

    let prev = Some(NtHandle::from_raw(next));
    assert_eq!(rig.pump(HostAnswer { prev, ..idle() }), NextRequest::Pending);
    assert!(weak.upgrade().is_none(), "freeing the IRP drops its thread reference");
    assert!(registry::lookup_client_id(CLIENT_TID).is_none(), "the id dies with the thread object");
}

#[test]
fn a_reaped_linux_thread_does_not_resolve_as_a_client_id() {
    let _guard = crate::tests::common::registry_test_lock();
    let linux = task(LINUX_TID);
    registry::insert(&linux);
    registry::mark_reaped(&linux);
    assert!(registry::lookup_client_id(LINUX_TID).is_none());
}
