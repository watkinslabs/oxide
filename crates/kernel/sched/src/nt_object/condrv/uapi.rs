//! Console driver wire contract: device type, control codes, process
//! parameter console markers, and the device-information answer.

/// Device type every console control code carries in bits 16..32.
pub const FILE_DEVICE_CONSOLE: u32 = 0x50;
/// Device characteristic reported with the console device type.
pub const FILE_DEVICE_ALLOW_APPCONTAINER_TRAVERSAL: u32 = 0x0002_0000;
const ANY: u32 = 0;
const READ: u32 = 1;
const WRITE: u32 = 2;

/// Buffered control code `function` of the console device.
pub const fn code(function: u32, access: u32) -> u32 { (FILE_DEVICE_CONSOLE << 16) | (access << 14) | (function << 2) }

pub const IOCTL_CONDRV_GET_MODE: u32 = code(0, READ);
pub const IOCTL_CONDRV_SET_MODE: u32 = code(1, WRITE);
pub const IOCTL_CONDRV_IS_UNIX: u32 = code(2, ANY);
pub const IOCTL_CONDRV_READ_CONSOLE: u32 = code(10, READ);
pub const IOCTL_CONDRV_READ_FILE: u32 = code(11, READ);
pub const IOCTL_CONDRV_READ_INPUT: u32 = code(12, READ);
pub const IOCTL_CONDRV_WRITE_INPUT: u32 = code(13, WRITE);
pub const IOCTL_CONDRV_PEEK: u32 = code(14, READ);
pub const IOCTL_CONDRV_GET_TITLE: u32 = code(17, READ);
pub const IOCTL_CONDRV_CTRL_EVENT: u32 = code(19, ANY);
pub const IOCTL_CONDRV_FLUSH: u32 = code(21, ANY);
pub const IOCTL_CONDRV_GET_PROCESS_LIST: u32 = code(23, ANY);
pub const IOCTL_CONDRV_READ_CONSOLE_CONTROL: u32 = code(24, READ);
pub const IOCTL_CONDRV_WRITE_CONSOLE: u32 = code(30, WRITE);
pub const IOCTL_CONDRV_WRITE_FILE: u32 = code(31, WRITE);
pub const IOCTL_CONDRV_GET_OUTPUT_INFO: u32 = code(34, READ);
pub const IOCTL_CONDRV_ACTIVATE: u32 = code(36, WRITE);
pub const IOCTL_CONDRV_BIND_PID: u32 = code(51, ANY);
pub const IOCTL_CONDRV_SETUP_INPUT: u32 = code(60, ANY);
/// Host-only notice: a screen buffer with the request's output id exists.
pub const IOCTL_CONDRV_INIT_OUTPUT: u32 = code(90, ANY);
/// Host-only notice: the screen buffer with the request's output id is gone.
pub const IOCTL_CONDRV_CLOSE_OUTPUT: u32 = code(91, ANY);

/// `ConsoleHandle` asking the starting process to allocate a console.
pub const CONSOLE_HANDLE_ALLOC: u64 = (-1i64) as u64;
/// As `CONSOLE_HANDLE_ALLOC`, for a console without a window.
pub const CONSOLE_HANDLE_ALLOC_NO_WINDOW: u64 = (-2i64) as u64;
/// `BIND_PID` target naming the caller's parent process.
pub const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
/// Console control events a process group can be sent.
pub const CTRL_C_EVENT: i32 = 0;
pub const CTRL_BREAK_EVENT: i32 = 1;

/// Whether `code` blocks in the host until input exists. # C: O(1)
pub const fn is_blocking_read(code: u32) -> bool {
    matches!(code, IOCTL_CONDRV_READ_INPUT | IOCTL_CONDRV_READ_CONSOLE | IOCTL_CONDRV_READ_CONSOLE_CONTROL | IOCTL_CONDRV_READ_FILE)
}

/// Whether `code` names a console-device control code. # C: O(1)
pub const fn is_console_code(code: u32) -> bool { code >> 16 == FILE_DEVICE_CONSOLE }
