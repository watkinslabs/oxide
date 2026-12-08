//! The account's machine profile record (`31x§2`):
//! `HKLM\...\ProfileList\<SID>` with `ProfileImagePath` and `Flags`, which
//! the Windows profile service writes at first logon, and the account's
//! entry in the user hive list, `HKU\<SID>`, a link to the account's own
//! hive (`31ac§3`), as a logon loads the hive there. Written by
//! `windows-profile` (root) beside the profile directory it creates; the
//! account's own setup never writes it.

use windows_registry::{Client, Request, Response, Root, Value, ValueType};

/// Machine key holding one subkey per account SID.
pub const PROFILE_LIST: &str = r"Software\Microsoft\Windows NT\CurrentVersion\ProfileList";
/// NT name of `C:\users` (`31x§1`).
const USERS_NT: &str = r"C:\users";
/// `Flags` of an ordinary local profile.
const LOCAL_PROFILE_FLAGS: u32 = 0;

/// Account SID in string form: the user SID every token of `uid` carries.
/// # C: O(1)
pub fn account_sid(uid: u32) -> String { windows_registry::ntsec::sid::unix_id(uid).to_string() }

/// NT path of account `name`'s profile directory. # C: O(name)
pub fn profile_path(name: &str) -> String { format!(r"{USERS_NT}\{name}") }

/// Machine subkey and values recorded for one account. # C: O(name)
pub fn entry(uid: u32, name: &str) -> (String, [(&'static str, Value); 2]) {
    let path: Vec<u8> = profile_path(name).encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
    (format!(r"{PROFILE_LIST}\{}", account_sid(uid)), [
        ("ProfileImagePath", Value { kind: ValueType::String, data: path }),
        ("Flags", Value { kind: ValueType::Dword, data: LOCAL_PROFILE_FLAGS.to_le_bytes().to_vec() }),
    ])
}

/// Write the account's record through a machine registry session. # C: O(1) requests
pub fn record(machine: &mut Client, uid: u32, name: &str) -> Result<(), String> {
    let (subkey, values) = entry(uid, name);
    let key = match machine.create_path(Request::Create { root: Root::LocalMachine, subkey: subkey.into(), options: 0, access: windows_registry::ntsec::access::KEY_READ | windows_registry::ntsec::access::KEY_WRITE, security: None, class: windows_registry::Name::new() }) {
        Ok(Response::Created { handle: key, .. }) => key,
        other => return Err(format!("create profile record: {other:?}")),
    };
    let mut result = Ok(());
    for (name, value) in values {
        match machine.execute(Request::Set { key, name: name.to_owned().into(), value }) {
            Ok(Response::Success) => {}
            other => { result = Err(format!("set {name}: {other:?}")); break; }
        }
    }
    let _ = machine.execute(Request::Close { key });
    result.and_then(|()| register_hive(machine, uid))
}

/// `HKU\<SID>`: a link to `\Registry\User\<SID>`, the account's own hive,
/// which its callers reach and every other caller does not. An existing
/// registration is rewritten. # C: O(1) requests
pub fn register_hive(machine: &mut Client, uid: u32) -> Result<(), String> {
    use windows_registry::ntsec::access::{KEY_READ, KEY_WRITE};
    use windows_registry::registry_wire::{REG_LINK, REG_OPTION_CREATE_LINK, REG_OPTION_OPEN_LINK, SYMBOLIC_LINK_VALUE};
    let sid = account_sid(uid);
    let create = Request::Create { root: Root::Users, subkey: sid.clone().into(), options: REG_OPTION_CREATE_LINK, access: KEY_READ | KEY_WRITE, security: None, class: windows_registry::Name::new() };
    let key = match machine.execute(create) {
        Ok(Response::Created { handle, .. }) => handle,
        Ok(Response::Failure(windows_registry::Error::NameCollision)) => match machine.execute(Request::Open { root: Root::Users, subkey: sid.clone().into(), access: KEY_READ | KEY_WRITE, options: REG_OPTION_OPEN_LINK }) {
            Ok(Response::Handle { handle, .. }) => handle,
            other => return Err(format!("open hive registration: {other:?}")),
        },
        other => return Err(format!("create hive registration: {other:?}")),
    };
    let target = format!(r"\Registry\User\{sid}").encode_utf16().flat_map(u16::to_le_bytes).collect();
    let result = match machine.execute(Request::Set { key, name: SYMBOLIC_LINK_VALUE.to_owned().into(), value: Value { kind: ValueType(REG_LINK), data: target } }) {
        Ok(Response::Success) => Ok(()),
        other => Err(format!("set hive registration: {other:?}")),
    };
    let _ = machine.execute(Request::Close { key });
    result
}

#[cfg(test)]
#[path = "tests/profile_list.rs"]
mod tests;
