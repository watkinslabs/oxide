use super::*;
use ipc::win32_window::{WindowRect, MAX_CLIENT_SURFACES};

fn window(state: &mut WindowManager) -> WindowId {
    let id = state.create(1, None, 0).unwrap();
    state.set_rect(id, WindowRect { left: 100, top: 50, right: 740, bottom: 530 }).unwrap();
    state.set_client_rect(id, WindowRect { left: 108, top: 81, right: 732, bottom: 522 }).unwrap();
    id
}

#[test]
fn admission_refuses_bad_handles_null_or_wide_xids_and_unknown_states_first() {
    assert_eq!(admit(0, 5, 1), Err(STATUS_INVALID_HANDLE));
    assert_eq!(admit(u64::from(u32::MAX) + 1, 5, 1), Err(STATUS_INVALID_HANDLE));
    assert_eq!(admit(0x20, 0, 1), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(admit(0x20, u64::from(u32::MAX) + 1, 1), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(admit(0x20, 5, 2), Err(STATUS_INVALID_PARAMETER));
    // Handle validity is decided before the display window's.
    assert_eq!(admit(0, 0, 9), Err(STATUS_INVALID_HANDLE));
    let request = admit(0x20, 5, 0).unwrap();
    assert_eq!((request.window.raw(), request.xid, request.bind), (0x20, 5, false));
}

#[test]
fn each_refusal_answers_its_own_status() {
    let mut state = WindowManager::new();
    let id = window(&mut state);
    let other = window(&mut state);
    let request = |window: WindowId, xid: u32, bind: bool| Request { window, xid, bind };
    assert_eq!(apply(&mut state, request(id, 7, true)), Ok(()));
    assert_eq!(apply(&mut state, request(other, 7, true)), Err(STATUS_OBJECT_NAME_COLLISION));
    assert_eq!(apply(&mut state, request(other, 7, false)), Err(STATUS_NOT_FOUND));
    for xid in 8..7 + MAX_CLIENT_SURFACES as u32 { apply(&mut state, request(id, xid, true)).unwrap(); }
    assert_eq!(apply(&mut state, request(id, 100, true)), Err(STATUS_QUOTA_EXCEEDED));
    state.destroy(other).unwrap();
    assert_eq!(apply(&mut state, request(other, 100, true)), Err(STATUS_INVALID_HANDLE));
    assert_eq!(apply(&mut state, request(id, 7, false)), Ok(()));
}

#[test]
fn placements_follow_the_client_area_of_the_window_record() {
    let mut state = WindowManager::new();
    let id = window(&mut state);
    assert!(placements(&state, id).is_empty());
    state.bind_client_surface(id, 0x260_0002).unwrap();
    assert_eq!(placements(&state, id), alloc::vec![ClientSurface::Place { xid: 0x260_0002,
        rect: Rect { x: 8, y: 31, width: 624, height: 441 } }]);
    // A resize the nonclient calculation answered moves the surface with it.
    state.set_rect(id, WindowRect { left: 100, top: 50, right: 420, bottom: 290 }).unwrap();
    state.set_client_rect(id, WindowRect { left: 108, top: 81, right: 412, bottom: 282 }).unwrap();
    assert_eq!(placement(&state, id, 0x260_0002), Some(ClientSurface::Place { xid: 0x260_0002,
        rect: Rect { x: 8, y: 31, width: 304, height: 201 } }));
    let record = syscall::nt_compositor::Record::new(syscall::nt_compositor::Opcode::ClientSurface, 1,
        u64::from(id.raw()), placements(&state, id)[0].encode().unwrap());
    assert!(record.is_ok());
}
