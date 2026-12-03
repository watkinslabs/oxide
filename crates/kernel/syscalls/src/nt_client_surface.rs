//! Client-surface binding edge (`31gb§2`), hosted-testable: admission of the
//! raw service words, the status each refusal answers, and the records that
//! place a window's bound surfaces on the display. The window record owns the
//! bindings (`ipc::win32_window` client surfaces); the gated window adapter
//! commits them and publishes these records.
use alloc::vec::Vec;
use ipc::win32_window::{ClientSurfaceError, WindowId, WindowManager};
use syscall::nt_compositor::{client_surface::ClientSurface, Rect};

pub(crate) const STATUS_SUCCESS: u64 = 0;
pub(crate) const STATUS_UNSUCCESSFUL: u64 = 0xc000_0001;
pub(crate) const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
pub(crate) const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
pub(crate) const STATUS_NO_MEMORY: u64 = 0xc000_0017;
pub(crate) const STATUS_OBJECT_NAME_COLLISION: u64 = 0xc000_0035;
pub(crate) const STATUS_QUOTA_EXCEEDED: u64 = 0xc000_0044;
pub(crate) const STATUS_NOT_FOUND: u64 = 0xc000_0225;

/// One admitted request: bind or release `xid` on `window`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct Request { pub window: WindowId, pub xid: u32, pub bind: bool }

/// Admit the raw words before any state is read. A handle beyond the window
/// space is a bad handle; a display window wider than 32 bits, a null one or
/// a state other than 0/1 is a bad parameter. # C: O(1)
pub(crate) fn admit(hwnd: u64, xid: u64, bind: u64) -> Result<Request, u64> {
    let window = u32::try_from(hwnd).ok().and_then(WindowId::from_raw).ok_or(STATUS_INVALID_HANDLE)?;
    let xid = u32::try_from(xid).ok().filter(|xid| *xid != 0).ok_or(STATUS_INVALID_PARAMETER)?;
    let bind = match bind { 0 => false, 1 => true, _ => return Err(STATUS_INVALID_PARAMETER) };
    Ok(Request { window, xid, bind })
}

/// The status a refused binding change answers. # C: O(1)
pub(crate) const fn status(error: ClientSurfaceError) -> u64 {
    match error {
        ClientSurfaceError::NoSuchWindow => STATUS_INVALID_HANDLE,
        ClientSurfaceError::NullSurface => STATUS_INVALID_PARAMETER,
        ClientSurfaceError::InUse => STATUS_OBJECT_NAME_COLLISION,
        ClientSurfaceError::Unbound => STATUS_NOT_FOUND,
        ClientSurfaceError::Limit => STATUS_QUOTA_EXCEEDED,
        ClientSurfaceError::NoMemory => STATUS_NO_MEMORY,
    }
}

/// Commit one admitted request to the window record. # C: O(N_windows)
pub(crate) fn apply(state: &mut WindowManager, request: Request) -> Result<(), u64> {
    let result = if request.bind { state.bind_client_surface(request.window, request.xid) }
                 else { state.unbind_client_surface(request.window, request.xid) };
    result.map_err(status)
}

/// Where one surface of `window` goes now: over the client area, in the
/// window's own coordinates. # C: O(N_windows)
pub(crate) fn placement(state: &WindowManager, window: WindowId, xid: u32) -> Option<ClientSurface> {
    let client = state.client_surface_rect(window)?;
    let rect = Rect { x: client.left, y: client.top,
        width: u32::try_from(client.right.checked_sub(client.left)?).ok()?,
        height: u32::try_from(client.bottom.checked_sub(client.top)?).ok()? };
    rect.validate_window().ok()?;
    Some(ClientSurface::Place { xid, rect })
}

/// Every bound surface's placement, after the window's geometry changed.
/// # C: O(N_windows * bound surfaces)
pub(crate) fn placements(state: &WindowManager, window: WindowId) -> Vec<ClientSurface> {
    state.client_surfaces(window).iter().filter_map(|xid| placement(state, window, *xid)).collect()
}

#[cfg(test)]
#[path = "nt_client_surface/tests.rs"]
mod tests;
