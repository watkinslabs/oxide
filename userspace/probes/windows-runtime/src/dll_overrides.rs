//! Account module load orders (`31p§3`): the `module=order` lines the image
//! lists (`winlayout::DLL_OVERRIDES`) for the compatibility layers installed
//! into the system folder, written by machine setup as
//! `HKCU\Software\Wine\DllOverrides` values in the setup account's HKCU, as
//! the layer's own installer records them. The Default user hive carries them
//! to every account (`31ac§3`).

use windows_registry::{Client, Request, Response, Root, Value, ValueType};

/// HKCU key the module loader reads load orders from.
pub const OVERRIDES_KEY: &str = r"Software\Wine\DllOverrides";

/// `(module, order)` pairs of a list: one `module=order` per line, blank
/// lines skipped; a line without `=` or with an empty side is refused.
/// # C: O(text)
pub fn parse(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (index, line) in text.lines().enumerate().filter(|(_, line)| !line.trim().is_empty()) {
        match line.trim().split_once('=') {
            Some((module, order)) if !module.is_empty() && !order.is_empty() => out.push((module.to_owned(), order.to_owned())),
            _ => return Err(format!("line {}: not module=order", index + 1)),
        }
    }
    Ok(out)
}

/// One order as a NUL-terminated UTF-16LE string value. # C: O(order)
pub fn order_value(order: &str) -> Value {
    Value { kind: ValueType::String, data: order.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() }
}

/// Write each pair through an account registry session. # C: O(pairs) requests
pub fn record(account: &mut Client, overrides: &[(String, String)]) -> Result<(), String> {
    let key = match account.create_path(Request::Create { root: Root::CurrentUser, subkey: OVERRIDES_KEY.to_owned().into(), options: 0, access: windows_registry::ntsec::access::KEY_READ | windows_registry::ntsec::access::KEY_WRITE, security: None, class: windows_registry::Name::new() }) {
        Ok(Response::Created { handle: key, .. }) => key,
        other => return Err(format!("create {OVERRIDES_KEY}: {other:?}")),
    };
    let mut result = Ok(());
    for (module, order) in overrides {
        match account.execute(Request::Set { key, name: module.clone().into(), value: order_value(order) }) {
            Ok(Response::Success) => {}
            other => { result = Err(format!("set {module}: {other:?}")); break; }
        }
    }
    let _ = account.execute(Request::Close { key });
    result
}

#[cfg(test)]
#[path = "tests/dll_overrides.rs"]
mod tests;
