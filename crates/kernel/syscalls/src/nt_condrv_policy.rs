//! Console-device decisions off the target gate: the names an open
//! resolves (members of `\Device\ConDrv`, names relative to a server,
//! console or connection handle), the bare device's read/write choice,
//! and the device-information answer. Member names match exactly; only
//! the device path itself is matched without regard to case.

use sched::nt_object::condrv::{STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER};

/// Status of a console-device name with no such member.
pub(crate) const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xc000_0034;
/// Data-access bits deciding the bare device's input or output choice.
const FILE_READ_DATA: u32 = 0x0001;
const FILE_WRITE_DATA: u32 = 0x0002;

/// A member of the console device.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum DeviceMember {
    /// `\Device\ConDrv` itself: the caller's console input or active output.
    Bare,
    CurrentIn, CurrentOut, Console, Input, Output, ScreenBuffer, Server, Connection,
}

/// A name opened relative to a console-device handle.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum RelativeMember { Reference, Connection }

/// Member of the console device that resolved object path `path` names:
/// `None` when the path is not below the device, `Err` for an unknown
/// member. # C: O(path)
pub(crate) fn device_member(path: &str) -> Option<Result<DeviceMember, u32>> {
    let device = sched::nt_object::condrv::CONDRV_DEVICE;
    if path.len() < device.len() || !path.is_char_boundary(device.len()) || !path[..device.len()].eq_ignore_ascii_case(device) { return None; }
    let rest = &path[device.len()..];
    if rest.is_empty() { return Some(Ok(DeviceMember::Bare)); }
    let member = rest.strip_prefix('\\')?;
    Some(match member {
        "CurrentIn" => Ok(DeviceMember::CurrentIn),
        "CurrentOut" => Ok(DeviceMember::CurrentOut),
        "Console" => Ok(DeviceMember::Console),
        "Input" => Ok(DeviceMember::Input),
        "Output" => Ok(DeviceMember::Output),
        "ScreenBuffer" => Ok(DeviceMember::ScreenBuffer),
        "Server" => Ok(DeviceMember::Server),
        "Connection" => Ok(DeviceMember::Connection),
        _ => Err(STATUS_OBJECT_NAME_NOT_FOUND),
    })
}

/// Relative member `name`, or `Err` when the root handle has none by that
/// name. A server and a connection answer `Reference`, a console answers
/// `Connection`. # C: O(name)
pub(crate) fn relative_member(name: &str, root_is_console: bool) -> Result<RelativeMember, u32> {
    match (name, root_is_console) {
        ("Reference", false) => Ok(RelativeMember::Reference),
        ("Connection", true) => Ok(RelativeMember::Connection),
        _ => Err(STATUS_OBJECT_NAME_NOT_FOUND),
    }
}

/// Whether an open of the bare device yields the active output (`true`)
/// or the console input, from the mapped `access` and whether the caller
/// is attached. # C: O(1)
pub(crate) fn bare_device_is_output(access: u32, attached: bool) -> Result<bool, u32> {
    if !attached { return Err(STATUS_INVALID_HANDLE); }
    let output = access & FILE_WRITE_DATA != 0;
    if output && access & FILE_READ_DATA != 0 { return Err(STATUS_INVALID_PARAMETER); }
    Ok(output)
}

/// `ConsoleHandle` of a process the runtime launcher starts. The launcher
/// stands where the desktop shell does: a console image it starts gets a
/// console of its own (a host window); a GUI image drops the request.
/// A terminal-attached start is not distinguished (KI-1412).
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) const INITIAL_CONSOLE_HANDLE: u64 = sched::nt_object::condrv::uapi::CONSOLE_HANDLE_ALLOC;

/// File-system information class naming the device record.
pub(crate) const FILE_FS_DEVICE_INFORMATION: u32 = 4;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;
const STATUS_NOT_IMPLEMENTED: u32 = 0xc000_0002;

/// Answer to a file-system information query of `class` with `length`
/// bytes of room on a console handle: the console device record, or a
/// refusal. # C: O(1)
pub(crate) fn device_information(class: u32, length: usize) -> (u32, alloc::vec::Vec<u8>) {
    use sched::nt_object::condrv::uapi::{FILE_DEVICE_ALLOW_APPCONTAINER_TRAVERSAL, FILE_DEVICE_CONSOLE};
    if class != FILE_FS_DEVICE_INFORMATION { return (STATUS_NOT_IMPLEMENTED, alloc::vec::Vec::new()); }
    let mut record = alloc::vec::Vec::with_capacity(8);
    record.extend_from_slice(&FILE_DEVICE_CONSOLE.to_le_bytes());
    record.extend_from_slice(&FILE_DEVICE_ALLOW_APPCONTAINER_TRAVERSAL.to_le_bytes());
    if length < record.len() { return (STATUS_BUFFER_TOO_SMALL, alloc::vec::Vec::new()); }
    (0, record)
}

#[cfg(test)]
#[path = "tests/nt_condrv_policy.rs"]
mod tests;
