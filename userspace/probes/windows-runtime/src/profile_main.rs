//! `windows-profile <uid>`: create one account's `C:\users\<account>` from
//! the Default profile template and record it in the machine profile list before its user manager starts
//! (`31x§1`, `31x§2`). Run as root by the per-user template unit the image
//! stages beside the user manager.

use std::ffi::CStr;
use std::process::ExitCode;

use windows_registry::{paths::MACHINE_SOCKET, Client};
use windows_runtime::default_profile;
use windows_runtime::profile::{ensure_profile, USERS_DIR, USERS_OWNER};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(uid), None) = (args.next().and_then(|text| text.parse::<u32>().ok()), args.next()) else {
        eprintln!("usage: windows-profile <uid>"); return ExitCode::from(2);
    };
    let Some((name, gid)) = account(uid) else { eprintln!("windows-profile: uid {uid} has no account"); return ExitCode::from(1); };
    match ensure_profile(std::path::Path::new(USERS_DIR), USERS_OWNER, &name, uid, gid) {
        Ok(outcome) => eprintln!("windows-profile: {USERS_DIR}/{name} uid={uid} {outcome:?}"),
        Err(error) => { eprintln!("windows-profile: {USERS_DIR}/{name} uid={uid} failed: {error:?}"); return ExitCode::from(1); }
    }
    // First logon copies the Default profile; later logons restore only
    // folders the account lacks. No template means machine setup never
    // completed, which the user manager's own requirement reports.
    let users = std::path::Path::new(USERS_DIR);
    let template = default_profile::template(users);
    if template.is_dir() {
        match default_profile::copy_into(&template, users, &name, uid, gid) {
            Ok(copied) => eprintln!("windows-profile: default profile into {name} dirs={} files={}", copied.dirs, copied.files),
            Err(error) => { eprintln!("windows-profile: default profile into {name} failed: {error:?}"); return ExitCode::from(1); }
        }
    } else { eprintln!("windows-profile: no default profile at {}", template.display()); }
    let recorded = Client::connect(std::path::Path::new(MACHINE_SOCKET)).map_err(|error| format!("{MACHINE_SOCKET}: {error}"))
        .and_then(|mut machine| windows_runtime::profile_list::record(&mut machine, uid, &name));
    match recorded {
        Ok(()) => { eprintln!("windows-profile: profile list {} recorded", windows_runtime::profile_list::account_sid(uid)); ExitCode::SUCCESS }
        Err(error) => { eprintln!("windows-profile: profile list for uid={uid} failed: {error}"); ExitCode::from(1) }
    }
}

/// Account name and primary group from the password database. # C: O(1)
fn account(uid: u32) -> Option<(String, u32)> {
    let mut buffer = vec![0u8; 16384];
    // SAFETY: an all-zero passwd is a valid out-record that getpwuid_r fills.
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: getpwuid_r writes only into the local record and buffer, whose sizes are passed.
    let status = unsafe { libc::getpwuid_r(uid, &mut entry, buffer.as_mut_ptr().cast(), buffer.len(), &mut result) };
    if status != 0 || result.is_null() { return None; }
    // SAFETY: a successful lookup leaves pw_name NUL-terminated inside `buffer`, which is still live.
    let name = unsafe { CStr::from_ptr(entry.pw_name) }.to_str().ok()?.to_owned();
    Some((name, entry.pw_gid))
}
