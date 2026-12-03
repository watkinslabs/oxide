//! Client-surface binding service (`31gb§2`): commit the binding to the
//! window record (`crate::nt_client_surface`), then have the display place
//! or forget the surface with no GUI lock held. A committed position places
//! every bound surface again (`follow_for_current`).
use super::owner::{with_state, with_state_mut};
use crate::nt_client_surface::{self as policy, STATUS_INVALID_HANDLE, STATUS_SUCCESS, STATUS_UNSUCCESSFUL};
use syscall::nt_compositor::client_surface::ClientSurface;

/// # C: O(N_windows) + ACK; # Sleeps: yes
pub(crate) fn bind_for_current(hwnd: u64, xid: u64, bind: u64) -> u64 {
    let request = match policy::admit(hwnd, xid, bind) { Ok(request) => request, Err(status) => return status };
    let committed = with_state_mut(|state| policy::apply(state, request)
        .map(|()| if request.bind { policy::placement(state, request.window, request.xid) } else { None }));
    let placement = match committed { Some(Ok(placement)) => placement, Some(Err(status)) => return status, None => return STATUS_INVALID_HANDLE };
    let record = match (request.bind, placement) {
        (true, Some(record)) => record,
        (false, _) => ClientSurface::Detach { xid: request.xid },
        (true, None) => { rollback(request); return STATUS_UNSUCCESSFUL; }
    };
    match super::bridge::publish_client_surface_current(hwnd, record) {
        Ok(()) => STATUS_SUCCESS,
        // A surface the display refused to place is no surface of the window.
        Err(_) if request.bind => { rollback(request); STATUS_UNSUCCESSFUL }
        // The binding is gone either way; the creator destroys the window next.
        Err(_) => STATUS_SUCCESS,
    }
}

fn rollback(request: policy::Request) {
    let _ = with_state_mut(|state| state.unbind_client_surface(request.window, request.xid));
}

/// Place every surface bound to `hwnd` over its committed client area.
/// # C: O(N_windows * bound surfaces) + one ACK each; # Sleeps: yes
pub(crate) fn follow_for_current(hwnd: u64) {
    let Ok(Some(window)) = policy::admit(hwnd, 1, 1).map(|request| Some(request.window)) else { return; };
    let Some(records) = with_state(|state| policy::placements(state, window)) else { return; };
    for record in records { let _ = super::bridge::publish_client_surface_current(hwnd, record); }
}
