//! LastError a NULL window creation reports: one table for every reject arm.
use ipc::win32_window::WindowError;

pub(super) const ERROR_ACCESS_DENIED: u32 = 5;
pub(super) const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
pub(super) const ERROR_INVALID_PARAMETER: u32 = 87;
/// An argument or UNICODE_STRING the call reads faulted.
pub(super) const ERROR_NOACCESS: u32 = 998;
pub(super) const ERROR_INVALID_WINDOW_HANDLE: u32 = 1400;
pub(super) const ERROR_INVALID_MENU_HANDLE: u32 = 1401;
/// WS_CHILD without a parent.
pub(super) const ERROR_TLW_WITH_WSCHILD: u32 = 1406;
pub(super) const ERROR_CANNOT_FIND_WND_CLASS: u32 = 1407;

/// A dead parent or owner and a window gone mid-creation both name the
/// handle; an unknown class names the class. # C: O(1)
pub(super) const fn window_error(error: WindowError) -> u32 {
    match error {
        WindowError::NoSuchWindow | WindowError::InvalidParent => ERROR_INVALID_WINDOW_HANDLE,
        WindowError::NoSuchClass => ERROR_CANNOT_FIND_WND_CLASS,
        WindowError::NoMemory => ERROR_NOT_ENOUGH_MEMORY,
        WindowError::WrongThread => ERROR_ACCESS_DENIED,
        WindowError::InvalidParameter | WindowError::ClassInUse | WindowError::NoFocus | WindowError::QueueFull
            | WindowError::PaintActive | WindowError::PaintNotActive | WindowError::NotVisible => ERROR_INVALID_PARAMETER,
    }
}
