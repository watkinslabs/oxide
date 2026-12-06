//! An IRP holds its requesting thread (`31gi§4`): the host opens the
//! requester by client id while dispatching, after that thread exited and
//! was reaped; the id stops resolving once the IRP is freed (`31f§4`).

use super::*;
use crate::{nt_cid, registry};

const CLIENT_TID: u32 = 0x0b39_1401;

#[test]
fn a_reaped_requester_opens_by_id_until_its_irp_is_freed() {
    let _guard = crate::tests::common::registry_test_lock();
    let rig = rig();
    let device = rig.device("\\Device\\B3914Requester");
    let client = task(CLIENT_TID);
    client.set_nt_personality(true);
    registry::insert(&client);
    let client_id = nt_cid::thread_id(&client);
    assert_ne!(client_id, 0);
    let requester = NtDeviceManager::requester(&client).expect("published thread");
    let _file = NtDeviceManager::open(&device, 1, 0, 0, Some(requester));
    let weak = Arc::downgrade(&client);
    registry::mark_reaped(&client);
    drop(client);

    let (_, next, tid, ..) = request(rig.pump(idle()));
    assert_eq!(tid, client_id, "the IRP names its requester's client id, not the host or the Linux tid");
    assert!(registry::lookup(CLIENT_TID).is_none(), "reaped: gone from the process table");
    let opened = nt_cid::lookup_thread(client_id).expect("client id of a referenced thread resolves");
    assert!(core::ptr::eq(Arc::as_ptr(&opened), weak.as_ptr()));
    drop(opened);

    let prev = Some(NtHandle::from_raw(next));
    assert_eq!(rig.pump(HostAnswer { prev, ..idle() }), NextRequest::Pending);
    assert!(weak.upgrade().is_none(), "freeing the IRP drops its thread reference");
    assert!(nt_cid::lookup_thread(client_id).is_none(), "the id dies with the thread object");
}
