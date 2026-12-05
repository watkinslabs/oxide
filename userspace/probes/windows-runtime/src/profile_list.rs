//! The account's machine profile record (`31x§2`):
//! `HKLM\...\ProfileList\<SID>` with `ProfileImagePath` and `Flags`, which
//! the Windows profile service writes at first logon. Written by
//! `windows-profile` (root) beside the profile directory it creates; the
//! account's own setup never writes it.

use windows_registry::{Client, Request, Response, Root, Value, ValueType};

/// Machine key holding one subkey per account SID.
pub const PROFILE_LIST: &str = r"Software\Microsoft\Windows NT\CurrentVersion\ProfileList";
/// NT name of `C:\users` (`31x§1`).
const USERS_NT: &str = r"C:\users";
/// NT authority and the account-domain subauthority of a Unix identity's SID.
const NT_AUTHORITY: u32 = 5;
const ACCOUNT_DOMAIN_RID: u32 = 21;
/// `Flags` of an ordinary local profile.
const LOCAL_PROFILE_FLAGS: u32 = 0;

/// Account SID in string form: the user SID every token of `uid` carries,
/// `S-1-5-21-<uid>`. # C: O(1)
pub fn account_sid(uid: u32) -> String { format!("S-1-{NT_AUTHORITY}-{ACCOUNT_DOMAIN_RID}-{uid}") }

/// Machine subkey and values recorded for one account. # C: O(name)
pub fn entry(uid: u32, name: &str) -> (String, [(&'static str, Value); 2]) {
    let path: Vec<u8> = format!(r"{USERS_NT}\{name}").encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
    (format!(r"{PROFILE_LIST}\{}", account_sid(uid)), [
        ("ProfileImagePath", Value { kind: ValueType::String, data: path }),
        ("Flags", Value { kind: ValueType::Dword, data: LOCAL_PROFILE_FLAGS.to_le_bytes().to_vec() }),
    ])
}

/// Write the account's record through a machine registry session. # C: O(1) requests
pub fn record(machine: &mut Client, uid: u32, name: &str) -> Result<(), String> {
    let (subkey, values) = entry(uid, name);
    let key = match machine.create_path(Request::Create { root: Root::LocalMachine, subkey, options: 0, access: windows_registry::ntsec::access::KEY_READ | windows_registry::ntsec::access::KEY_WRITE, security: None, class: String::new() }) {
        Ok(Response::Created { handle: key, .. }) => key,
        other => return Err(format!("create profile record: {other:?}")),
    };
    let mut result = Ok(());
    for (name, value) in values {
        match machine.execute(Request::Set { key, name: name.to_owned(), value }) {
            Ok(Response::Success) => {}
            other => { result = Err(format!("set {name}: {other:?}")); break; }
        }
    }
    let _ = machine.execute(Request::Close { key });
    result
}

#[cfg(test)]
#[path = "tests/profile_list.rs"]
mod tests;
