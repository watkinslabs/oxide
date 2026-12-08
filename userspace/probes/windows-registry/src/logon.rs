//! Logon environment (`31ac§3`): the account service loads the account hive
//! at logon and writes its `Volatile Environment` key from the account's
//! machine profile record, its user shell folders and the computer name,
//! before it serves any caller. Each process's environment is then built from
//! that key (`31e§5`); nothing else writes it.
use super::*;

/// Account key the logon writes, volatile: it never reaches the hive file,
/// so every logon writes it afresh.
pub const VOLATILE_ENVIRONMENT: &str = "Volatile Environment";
/// Account key naming the shell folders, unexpanded.
pub const USER_SHELL_FOLDERS: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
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
    match value.get(..PROFILE_VARIABLE.len()) {
        Some(head) if head.eq_ignore_ascii_case(PROFILE_VARIABLE) => format!("{profile}{}", &value[PROFILE_VARIABLE.len()..]),
        _ => value.to_owned(),
    }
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
    /// The account's `AppData` and `Local AppData` shell folders, unexpanded.
    /// # C: O(depth log N)
    pub fn logon_shell_folders(&mut self) -> (Option<String>, Option<String>) {
        let Response::Handle { handle, .. } = self.execute(Request::Open { root: Root::CurrentUser, subkey: USER_SHELL_FOLDERS.into(), access: ntsec::access::KEY_READ, options: 0 })
            else { return (None, None) };
        let mut read = |name: &str| match self.execute(Request::Query { key: handle, name: name.into() }) { Response::Value(value) => value_text(&value), _ => None };
        let folders = (read(APP_DATA.0), read(LOCAL_APP_DATA.0));
        self.execute(Request::Close { key: handle });
        folders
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
