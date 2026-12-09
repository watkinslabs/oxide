//! Logon environment (`31ac§3`): the account service loads the account hive
//! at logon and writes its `Volatile Environment` key from the account's
//! machine profile record, its user shell folders and the computer name,
//! before it serves any caller. Each process's environment is then built from
//! that key (`31e§5`); nothing else writes it. The same logon resolves every
//! user shell folder into the account's `Shell Folders` cache, so a new
//! account's profile is complete before its first program runs.
use super::*;

/// Account key the logon writes, volatile: it never reaches the hive file,
/// so every logon writes it afresh.
pub const VOLATILE_ENVIRONMENT: &str = "Volatile Environment";
/// Account key naming the shell folders, unexpanded.
pub const USER_SHELL_FOLDERS: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
/// Account key caching each user shell folder's resolved path, `REG_SZ`;
/// shell folder resolution rewrites a value whenever it resolves that folder.
pub const SHELL_FOLDERS: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders";
/// Machine key holding one profile record per account SID.
pub const PROFILE_LIST: &str = r"Software\Microsoft\Windows NT\CurrentVersion\ProfileList";
/// Machine key holding the running computer name.
pub const ACTIVE_COMPUTER_NAME: &str = r"System\CurrentControlSet\Control\ComputerName\ActiveComputerName";
/// Session and client name of the console session.
const CONSOLE: &str = "Console";
/// Variable an unexpanded shell folder names the profile through.
const PROFILE_VARIABLE: &str = "%USERPROFILE%";
/// Shell folders read, with the profile-relative default of each.
const APP_DATA: (&str, &str) = ("AppData", r"AppData\Roaming");
const LOCAL_APP_DATA: (&str, &str) = ("Local AppData", r"AppData\Local");

/// What one logon knows about its account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Logon {
    /// Account name.
    pub user: String,
    /// NT path of the account's profile directory (`ProfileImagePath`).
    pub profile: String,
    /// Computer name; the logon domain of a local account.
    pub computer: Option<String>,
    /// `AppData` and `Local AppData` as the account's shell folders name
    /// them, unexpanded; absent folders take the profile-relative default.
    pub app_data: Option<String>,
    pub local_app_data: Option<String>,
}

/// The `Volatile Environment` values one logon writes, in the order it
/// writes them. # C: O(values)
pub fn volatile_values(logon: &Logon) -> Vec<(&'static str, String)> {
    let mut values = vec![("APPDATA", shell_folder(logon.app_data.as_deref(), &logon.profile, APP_DATA.1)), ("CLIENTNAME", CONSOLE.to_owned())];
    values.push(("USERPROFILE", logon.profile.clone()));
    // A drive-letter profile splits into its drive and the rest of its path.
    if let Some((drive, path)) = drive_split(&logon.profile) {
        values.push(("HOMEPATH", path.to_owned()));
        values.push(("HOMEDRIVE", drive.to_owned()));
    }
    values.push(("USERNAME", logon.user.clone()));
    values.push(("HOMESHARE", String::new()));
    values.push(("LOCALAPPDATA", shell_folder(logon.local_app_data.as_deref(), &logon.profile, LOCAL_APP_DATA.1)));
    if let Some(computer) = &logon.computer {
        values.push(("USERDOMAIN", computer.clone()));
        values.push(("LOGONSERVER", format!(r"\\{computer}")));
    }
    values.push(("SESSIONNAME", CONSOLE.to_owned()));
    values
}

/// `X:` and the rest of a drive-letter path. # C: O(1)
fn drive_split(path: &str) -> Option<(&str, &str)> {
    let bytes = path.as_bytes();
    (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':').then(|| path.split_at(2))
}

/// One shell folder's path: the account's value with the profile variable
/// expanded (case-insensitive), else the profile-relative default. # C: O(path)
pub fn shell_folder(value: Option<&str>, profile: &str, default: &str) -> String {
    let Some(value) = value.filter(|value| !value.is_empty()) else { return format!(r"{profile}\{default}"); };
    expand_profile(value, profile).unwrap_or_else(|| value.to_owned())
}

/// `text` naming the profile through `PROFILE_VARIABLE` (case-insensitive),
/// with the profile directory in its place; the rest is appended below it.
/// Text not starting with the variable: `None`. # C: O(path)
fn expand_profile(text: &str, profile: &str) -> Option<String> {
    let head = text.get(..PROFILE_VARIABLE.len())?;
    if !head.eq_ignore_ascii_case(PROFILE_VARIABLE) { return None; }
    let rest = text[PROFILE_VARIABLE.len()..].trim_start_matches('\\');
    Some(if rest.is_empty() { profile.to_owned() } else { format!(r"{profile}\{rest}") })
}

/// The path one `User Shell Folders` value resolves to, as shell folder
/// resolution caches it in `Shell Folders`: `REG_SZ` text and `REG_EXPAND_SZ`
/// text not starting with `%` verbatim; `REG_EXPAND_SZ` naming the profile
/// variable expanded. Any other variable or value type: `None` (the logon
/// has no process environment to expand it; resolution caches it on use).
/// # C: O(path)
pub fn resolved_shell_folder(value: &Value, profile: &str) -> Option<String> {
    let text = value_text(value)?;
    if value.kind == ValueType::ExpandString && text.starts_with('%') { return expand_profile(&text, profile); }
    Some(text)
}

/// The `Shell Folders` values a logon writes: every user shell folder that
/// resolves (`resolved_shell_folder`), under its own name. # C: O(folders × path)
pub fn shell_folder_cache(folders: &[(Name, Value)], profile: &str) -> Vec<(Name, String)> {
    folders.iter().filter_map(|(name, value)| Some((name.clone(), resolved_shell_folder(value, profile)?))).collect()
}

/// `AppData` and `Local AppData` as the account's user shell folders name
/// them, unexpanded. # C: O(folders)
pub fn logon_folders(folders: &[(Name, Value)]) -> (Option<String>, Option<String>) {
    let text = |wanted: &str| folders.iter().find(|(name, _)| name.eq_ignore_ascii_case(wanted)).and_then(|(_, value)| value_text(value));
    (text(APP_DATA.0), text(LOCAL_APP_DATA.0))
}

/// UTF-16 registry text up to its first NUL. # C: O(data)
pub fn value_text(value: &Value) -> Option<String> {
    if value.kind != ValueType::String && value.kind != ValueType::ExpandString { return None; }
    let units: Vec<u16> = value.data.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    let end = units.iter().position(|unit| *unit == 0).unwrap_or(units.len());
    String::from_utf16(&units[..end]).ok()
}

fn string_value(text: &str) -> Value {
    Value { kind: ValueType::String, data: text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() }
}

impl RegistryStore {
    /// The logon's writes into the loaded account hive of `user`, whose
    /// profile directory is `profile` (NT path): the `Shell Folders` cache of
    /// every resolvable user shell folder, then the `Volatile Environment`.
    /// Each write is attempted; failures are reported together.
    /// # C: O(user shell folders × depth log N)
    pub fn logon(&mut self, user: String, profile: String, computer: Option<String>) -> Result<(), String> {
        let folders = self.user_shell_folders();
        let cache = shell_folder_cache(&folders, &profile);
        let (app_data, local_app_data) = logon_folders(&folders);
        let mut failures = Vec::new();
        if !cache.is_empty() { if let Err(error) = self.write_shell_folder_cache(&cache) { failures.push(format!("shell folders: {error:?}")); } }
        let values = volatile_values(&Logon { user, profile, computer, app_data, local_app_data });
        if let Err(error) = self.write_logon_environment(&values) { failures.push(format!("volatile environment: {error:?}")); }
        if failures.is_empty() { Ok(()) } else { Err(failures.join("; ")) }
    }

    /// The account's user shell folders, unexpanded; none when the key is
    /// absent. # C: O(depth log N + values)
    pub fn user_shell_folders(&mut self) -> Vec<(Name, Value)> {
        let Response::Handle { handle, .. } = self.execute(Request::Open { root: Root::CurrentUser, subkey: USER_SHELL_FOLDERS.into(), access: ntsec::access::KEY_READ, options: 0 })
            else { return Vec::new() };
        let folders = match self.execute(Request::EnumValues { key: handle }) { Response::Values(values) => values, _ => Vec::new() };
        self.execute(Request::Close { key: handle });
        folders
    }

    /// Write `entries` into the account's `Shell Folders` cache as `REG_SZ`,
    /// creating the key; values not named stay. # C: O(entries × depth log N)
    pub fn write_shell_folder_cache(&mut self, entries: &[(Name, String)]) -> Result<(), Error> {
        use ntsec::access::{KEY_READ, KEY_WRITE};
        let create = Request::Create { root: Root::CurrentUser, subkey: SHELL_FOLDERS.into(), options: 0, access: KEY_READ | KEY_WRITE, security: None, class: Name::new() };
        let key = match self.execute(create) { Response::Created { handle, .. } => handle, Response::Failure(error) => return Err(error), _ => return Err(Error::InvalidPath) };
        let mut result = Ok(());
        for (name, text) in entries {
            if let Response::Failure(error) = self.execute(Request::Set { key, name: name.clone(), value: string_value(text) }) { result = Err(error); break; }
        }
        self.execute(Request::Close { key });
        result
    }

    /// Replace the account's `Volatile Environment` with `values`, as a
    /// volatile key. A key an earlier process created as a persistent one is
    /// removed first, so the logon's key is the only one. # C: O(values × depth log N)
    pub fn write_logon_environment(&mut self, values: &[(&str, String)]) -> Result<(), Error> {
        use ntsec::access::{DELETE, KEY_READ, KEY_WRITE};
        if let Response::Handle { handle, .. } = self.execute(Request::Open { root: Root::CurrentUser, subkey: VOLATILE_ENVIRONMENT.into(), access: DELETE, options: 0 }) {
            let deleted = self.execute(Request::DeleteKey { key: handle });
            self.execute(Request::Close { key: handle });
            if let Response::Failure(error) = deleted { return Err(error); }
        }
        let create = Request::Create { root: Root::CurrentUser, subkey: VOLATILE_ENVIRONMENT.into(), options: registry_wire::REG_OPTION_VOLATILE,
            access: KEY_READ | KEY_WRITE, security: None, class: Name::new() };
        let key = match self.execute(create) { Response::Created { handle, .. } => handle, Response::Failure(error) => return Err(error), _ => return Err(Error::InvalidPath) };
        let mut result = Ok(());
        for (name, text) in values {
            if let Response::Failure(error) = self.execute(Request::Set { key, name: (*name).into(), value: string_value(text) }) { result = Err(error); break; }
        }
        self.execute(Request::Close { key });
        result
    }
}

/// Read the machine facts of account `uid`'s logon through the system
/// service at `machine`: its profile record's directory and the computer
/// name. `None` when the account has no profile record. # C: O(1) requests
pub fn machine_facts(machine: &Path, uid: u32) -> io::Result<Option<(String, Option<String>)>> {
    let mut client = Client::connect(machine)?;
    let text = |client: &mut Client, subkey: String, name: &str| -> io::Result<Option<String>> {
        let Response::Handle { handle, .. } = client.follow(Request::Open { root: Root::LocalMachine, subkey: subkey.as_str().into(), access: ntsec::access::KEY_READ, options: 0 })? else { return Ok(None) };
        let value = match client.execute(Request::Query { key: handle, name: name.into() })? { Response::Value(value) => value_text(&value), _ => None };
        client.execute(Request::Close { key: handle })?;
        Ok(value)
    };
    let sid = ntsec::sid::unix_id(uid).to_string();
    let Some(profile) = text(&mut client, format!(r"{PROFILE_LIST}\{sid}"), "ProfileImagePath")? else { return Ok(None) };
    let computer = text(&mut client, ACTIVE_COMPUTER_NAME.to_owned(), "ComputerName")?;
    Ok(Some((profile, computer)))
}

#[cfg(test)]
#[path = "logon/tests.rs"]
mod tests;
