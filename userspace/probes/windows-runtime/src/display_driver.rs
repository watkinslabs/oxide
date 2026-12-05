//! Graphics driver the desktop process selects (`31fl§6`): the account's
//! `HKCU\Software\Wine\Drivers` `Graphics` list, read when the desktop
//! process starts with no driver on its command line. The window server and
//! display belong to the kernel, so no user-mode graphics driver is loaded:
//! the list names only the null driver. Machine setup writes it into the
//! setup account's HKCU before the installer runs, and the Default user
//! hive carries it to every account (`31ac§3`).

use windows_registry::{Client, Request, Response, Root, Value, ValueType};

/// HKCU key holding the driver lists.
pub const DRIVERS_KEY: &str = r"Software\Wine\Drivers";
/// Value naming the graphics driver list, comma-separated, first loadable wins.
pub const GRAPHICS_VALUE: &str = "Graphics";
/// No graphics driver module: the kernel owns the display.
pub const NULL_DRIVER: &str = "null";

/// `Graphics` as a NUL-terminated UTF-16LE string value. # C: O(1)
pub fn graphics_value() -> Value {
    Value { kind: ValueType::String, data: NULL_DRIVER.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() }
}

/// Write the selection through an account registry session. # C: O(1) requests
pub fn record(account: &mut Client) -> Result<(), String> {
    let key = match account.create_path(Request::Create { root: Root::CurrentUser, subkey: DRIVERS_KEY.to_owned().into(), options: 0, access: windows_registry::ntsec::access::KEY_READ | windows_registry::ntsec::access::KEY_WRITE, security: None, class: windows_registry::Name::new() }) {
        Ok(Response::Created { handle: key, .. }) => key,
        other => return Err(format!("create {DRIVERS_KEY}: {other:?}")),
    };
    let result = match account.execute(Request::Set { key, name: GRAPHICS_VALUE.to_owned().into(), value: graphics_value() }) {
        Ok(Response::Success) => Ok(()),
        other => Err(format!("set {GRAPHICS_VALUE}: {other:?}")),
    };
    let _ = account.execute(Request::Close { key });
    result
}

#[cfg(test)]
#[path = "tests/display_driver.rs"]
mod tests;
