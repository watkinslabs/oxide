//! Initial Windows process environment, layered as the Unix-side loader
//! builds it: host variables (special names renamed `WINE_HOST_*`, ignored
//! names dropped), then loader-owned dynamic variables, then the registry
//! environment. A later layer replaces an earlier entry; names compare
//! case-insensitively and the first match is removed before the new value is
//! appended.

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use windows_registry::{Client, Request, Response, Root, Value, ValueType};

use crate::BuildError;

/// Host names renamed `WINE_HOST_<name>` because Windows owns them.
const SPECIAL: &[&str] = &["PATH=", "PWD=", "HOME=", "TEMP=", "TMP=", "TMPDIR=", "XDG_"];
/// Host names never imported.
const IGNORED: &[&str] = &["NIXPKGS_", "QT_", "SDL_AUDIODRIVER=", "SDL_AUDIO_DRIVER=", "SDL_VIDEODRIVER=", "SDL_VIDEO_DRIVER=", "WAYLAND_DISPLAY=", "VK_"];
const HOST_PREFIX: &str = "WINE_HOST_";
const WINE_PREFIX: &str = "WINE";
/// Fallback account name when neither `USER` nor the password database names one.
const DEFAULT_USER: &str = "wine";
const SYSTEM_DRIVE: &str = "C:";
const SYSTEM_ROOT: &str = "C:\\windows";
/// Runtime module directory list: one entry, then the terminating name.
const DLL_DIR_FIRST: &str = "WINEDLLDIR0";
const DLL_DIR_END: &str = "WINEDLLDIR1";

const MACHINE_ENV: &str = r"System\CurrentControlSet\Control\Session Manager\Environment";
const PROFILE_LIST: &str = r"Software\Microsoft\Windows NT\CurrentVersion\ProfileList";
const CURRENT_VERSION: &str = r"Software\Microsoft\Windows\CurrentVersion";
const ACTIVE_COMPUTER_NAME: &str = r"System\CurrentControlSet\Control\ComputerName\ActiveComputerName";

/// Read-only registry view the registry layer consumes.
pub trait RegistrySource {
    /// Every value of one key, in enumeration order; `None` when the key is absent.
    fn values(&mut self, root: Root, key: &str) -> Option<Vec<(String, Value)>>;
}

impl RegistrySource for Client {
    fn values(&mut self, root: Root, key: &str) -> Option<Vec<(String, Value)>> {
        let Ok(Response::Handle { handle, .. }) = self.follow(Request::Open { root, subkey: key.to_owned().into(), access: windows_registry::ntsec::access::KEY_READ, options: 0 }) else { return None; };
        // The launch environment is Unix text: a name holding an unpaired
        // surrogate reads lossily here, as any wide-to-Unix conversion does.
        let values = match self.enum_values(handle) { Ok(Response::Values(values)) => Some(values.into_iter().map(|(name, value)| (name.to_string_lossy(), value)).collect()), _ => None };
        // The session outlives this read (a launch hands it to the kernel), so
        // the handle is released here rather than left in the session.
        let _ = self.execute(Request::Close { key: handle });
        values
    }
}

/// Ordered `NAME=value` list with case-insensitive replacement.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Environment { entries: Vec<(String, String)> }

impl Environment {
    /// Import the host layer. Names starting `WINE` whose remainder is special
    /// or ignored lose the prefix; ignored names are dropped; a name with a
    /// `WINE_HOST_` twin is dropped; special names gain `WINE_HOST_`.
    /// # C: O(host bytes)
    pub fn from_host<I>(host: I) -> Self where I: IntoIterator<Item = (OsString, OsString)> {
        let pairs: Vec<String> = host.into_iter().map(|(name, value)| {
            let mut text = String::from_utf8_lossy(name.as_bytes()).into_owned();
            text.push('='); text.push_str(&String::from_utf8_lossy(value.as_bytes())); text
        }).collect();
        let mut env = Self::default();
        for pair in &pairs {
            let mut text: &str = pair;
            let mut renamed = String::new();
            if let Some(rest) = text.strip_prefix(WINE_PREFIX) {
                if starts_any(rest, SPECIAL) || starts_any(rest, IGNORED) { text = rest; }
            } else if starts_any(text, IGNORED) || host_twin_exists(&pairs, text) { continue; }
            else if starts_any(text, SPECIAL) { renamed = format!("{HOST_PREFIX}{text}"); }
            let text = if renamed.is_empty() { text } else { &renamed };
            let Some((name, value)) = text.split_once('=') else { continue; };
            if name.is_empty() { continue; }
            env.entries.push((name.to_owned(), value.to_owned()));
        }
        env
    }

    /// Replace (or with `None` remove) one variable. # C: O(entries)
    pub fn set(&mut self, name: &str, value: Option<&str>) {
        if let Some(index) = self.entries.iter().position(|(key, _)| key.eq_ignore_ascii_case(name)) { self.entries.remove(index); }
        if let Some(value) = value { self.entries.push((name.to_owned(), value.to_owned())); }
    }

    /// # C: O(entries)
    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
    }

    /// Loader-owned variables: the loader's own directories as NT names, the
    /// account name and the system drive/root. A directory no drive reaches
    /// is removed rather than published under an invented name. The runtime
    /// module directory is `WINEDLLDIR0`; `WINEDLLDIR1` is removed, ending the
    /// list. # C: O(entries + directory depth × drives)
    pub fn add_dynamic(&mut self, user: &str, paths: &LoaderPaths) {
        for (name, path) in [("WINEDATADIR", paths.data_dir.as_deref()), ("WINEHOMEDIR", paths.home_dir.as_deref()), ("WINECONFIGDIR", paths.config_dir.as_deref()), (DLL_DIR_FIRST, paths.dll_dir.as_deref())] {
            let value = path.and_then(|path| crate::nt_names::unix_to_nt_name(&paths.dos_root, path));
            self.set(name, value.as_deref());
        }
        self.set(DLL_DIR_END, None);
        self.set("WINEUSERNAME", Some(user));
        self.set("SystemDrive", Some(SYSTEM_DRIVE));
        self.set("SystemRoot", Some(SYSTEM_ROOT));
    }

    /// Registry layer: machine, user and volatile environment keys, then the
    /// profile, program-files and computer-name variables. # C: O(values × entries)
    pub fn add_registry(&mut self, registry: &mut dyn RegistrySource) {
        for (root, key) in [(Root::LocalMachine, MACHINE_ENV), (Root::CurrentUser, "Environment"), (Root::CurrentUser, "Volatile Environment")] {
            for (name, value) in registry.values(root, key).unwrap_or_default() { self.add_registry_variable(&name, &value); }
        }
        if let Some(profiles) = registry.values(Root::LocalMachine, PROFILE_LIST) {
            if let Some(data) = self.lookup(&profiles, "ProgramData") { self.set("ALLUSERSPROFILE", Some(&data)); self.set("ProgramData", Some(&data)); }
            if let Some(data) = self.lookup(&profiles, "PUBLIC") { self.set("PUBLIC", Some(&data)); }
        }
        if let Some(version) = registry.values(Root::LocalMachine, CURRENT_VERSION) {
            for (dir, x86, native, plain, w6432) in [
                ("ProgramFilesDir", "ProgramFilesDir (x86)", "ProgramFiles(x86)", "ProgramFiles", "ProgramW6432"),
                ("CommonFilesDir", "CommonFilesDir (x86)", "CommonProgramFiles(x86)", "CommonProgramFiles", "CommonProgramW6432"),
            ] {
                if let Some(value) = self.lookup(&version, x86) {
                    self.set(native, Some(&value));
                    if let Some(value) = self.lookup(&version, dir) { self.set(w6432, Some(&value)); }
                } else if let Some(value) = self.lookup(&version, dir) { self.set(plain, Some(&value)); }
            }
        }
        if let Some(computer) = registry.values(Root::LocalMachine, ACTIVE_COMPUTER_NAME) {
            if let Some(name) = self.lookup(&computer, "ComputerName") { self.set("COMPUTERNAME", Some(&name)); }
        }
    }

    /// One enumerated value: empty data is skipped, expandable strings expand
    /// against the environment built so far, and `PATH` appends to an existing
    /// `PATH` rather than replacing it. # C: O(value + entries)
    fn add_registry_variable(&mut self, name: &str, value: &Value) {
        let Some(mut data) = text(value) else { return; };
        if data.is_empty() { return; }
        if value.kind == ValueType::ExpandString { data = self.expand(&data); }
        if name.eq_ignore_ascii_case("PATH") { if let Some(path) = self.get("PATH") { data = format!("{path};{data}"); } }
        self.set(name, Some(&data));
    }

    /// Named string value of an enumerated key, expanded when expandable. # C: O(values + value)
    fn lookup(&self, values: &[(String, Value)], name: &str) -> Option<String> {
        let (_, value) = values.iter().find(|(key, _)| key.eq_ignore_ascii_case(name))?;
        let data = text(value)?;
        Some(if value.kind == ValueType::ExpandString { self.expand(&data) } else { data })
    }

    /// `%NAME%` references resolve against current entries; unknown names and
    /// an unterminated reference stay literal. # C: O(source × entries)
    pub fn expand(&self, source: &str) -> String {
        let mut out = String::new();
        let mut rest = source;
        while let Some(start) = rest.find('%') {
            out.push_str(&rest[..start]);
            let tail = &rest[start + 1..];
            let Some(end) = tail.find('%') else { out.push_str(&rest[start..]); return out; };
            match self.get(&tail[..end]) { Some(value) => out.push_str(value), None => { out.push('%'); out.push_str(&tail[..end]); out.push('%'); } }
            rest = &tail[end + 1..];
        }
        out.push_str(rest);
        out
    }

    /// Native environment block: `NAME=value` UTF-16 strings and a final empty string.
    /// # C: O(entries)
    pub fn block(&self) -> Result<Box<[u8]>, BuildError> {
        let mut units = Vec::new();
        for (name, value) in &self.entries {
            if name.is_empty() || name.contains('=') || name.contains('\0') || value.contains('\0') { return Err(BuildError::InvalidEnvironment); }
            units.extend(format!("{name}={value}").encode_utf16()); units.push(0);
        }
        if units.is_empty() { units.push(0); }
        units.push(0);
        Ok(units.iter().flat_map(|unit| unit.to_le_bytes()).collect::<Vec<_>>().into_boxed_slice())
    }

    /// # C: O(1)
    pub fn entries(&self) -> &[(String, String)] { &self.entries }
}

/// Unix directories the loader publishes as `WINEDATADIR` (runtime data:
/// `nls/`, `wine.inf`), `WINEHOMEDIR`, `WINECONFIGDIR` (the machine
/// configuration directory, `31x§2`) and `WINEDLLDIR0` (runtime modules,
/// the installer's copy source).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoaderPaths {
    pub dos_root: PathBuf,
    pub data_dir: Option<PathBuf>,
    pub home_dir: Option<PathBuf>,
    pub config_dir: Option<PathBuf>,
    pub dll_dir: Option<PathBuf>,
}

impl Default for LoaderPaths {
    fn default() -> Self { Self { dos_root: PathBuf::from(crate::nt_names::DOS_ROOT), data_dir: None, home_dir: None, config_dir: None, dll_dir: None } }
}

impl LoaderPaths {
    /// One launch's directories: the data directory holds the NLS catalog
    /// (`<data>/nls/<file>`), `config` is the configuration directory, the
    /// home directory is the account's `HOME`, and the runtime module
    /// directory derives from the Unix library directory. # C: O(path bytes)
    pub fn for_launch(config: &Path, nls_file: &Path, unixlib: &Path) -> Self {
        Self {
            data_dir: nls_file.parent().and_then(Path::parent).map(Path::to_path_buf),
            home_dir: std::env::var_os("HOME").map(PathBuf::from).filter(|path| path.is_absolute()),
            config_dir: Some(config.to_path_buf()),
            dll_dir: Some(runtime_dir(unixlib)),
            ..Self::default()
        }
    }
}

/// Runtime module directory of one Unix library directory (`31p§3`). # C: O(path bytes)
fn runtime_dir(unixlib: &Path) -> PathBuf {
    PathBuf::from(std::ffi::OsString::from_vec(pe::builtin::runtime_dll_dir(unixlib.as_os_str().as_bytes())))
}

/// Variables one launch sets in the loader's own Unix environment.
#[derive(Clone, Debug, Default)]
pub struct LaunchEnvironment { vars: Vec<(String, String)>, paths: LoaderPaths }

impl LaunchEnvironment {
    /// # C: O(vars)
    pub fn new<I>(vars: I) -> Self where I: IntoIterator<Item = (String, String)> { Self { vars: vars.into_iter().collect(), paths: LoaderPaths::default() } }

    /// Publish these loader directories in the dynamic layer. # C: O(1)
    pub fn with_paths(mut self, paths: LoaderPaths) -> Self { self.paths = paths; self }

    /// Host environment with the launch variables applied, then the dynamic
    /// layer, then the registry layer read through `registry` when present.
    /// # C: O(host bytes + registry values × entries)
    pub fn build(self, registry: Option<&mut dyn RegistrySource>) -> Result<Environment, BuildError> {
        let mut env = Environment::from_host(self.unix()?);
        env.add_dynamic(&account_name(std::env::var("USER").ok().as_deref()), &self.paths);
        if let Some(registry) = registry { env.add_registry(registry); }
        Ok(env)
    }

    /// The loader's own Unix environment: the host environment with the
    /// launch variables applied, unrenamed. Native libraries read it as libc
    /// `environ`; the Windows block `build` makes is a translation of it.
    /// # C: O(host bytes)
    pub fn unix(&self) -> Result<Vec<(OsString, OsString)>, BuildError> { self.unix_with(std::env::vars_os()) }

    fn unix_with<I>(&self, host: I) -> Result<Vec<(OsString, OsString)>, BuildError> where I: IntoIterator<Item = (OsString, OsString)> {
        let mut host: Vec<(OsString, OsString)> = host.into_iter().collect();
        for (name, value) in &self.vars {
            if name.is_empty() || name.contains('=') || name.contains('\0') || value.contains('\0') { return Err(BuildError::InvalidEnvironment); }
            host.retain(|(key, _)| key.as_bytes() != name.as_bytes());
            host.push((name.into(), value.into()));
        }
        Ok(host)
    }

    /// Native Unix environment block (`syscall::nt_unix_environ`) for `unix`.
    /// # C: O(bytes)
    pub fn unix_block(unix: &[(OsString, OsString)]) -> Result<Box<[u8]>, BuildError> {
        syscall::nt_unix_environ::encode(unix.iter().map(|(name, value)| (name.as_bytes(), value.as_bytes())))
            .map(Vec::into_boxed_slice).ok_or(BuildError::InvalidEnvironment)
    }

    /// Build with a registry session of its own on `socket`. # C: O(build)
    pub fn build_with_registry_at(self, socket: &Path) -> Result<Environment, BuildError> {
        let mut client = Client::connect(socket).map_err(BuildError::Io)?;
        self.build(Some(&mut client))
    }
}

/// Account name the loader publishes: `USER`, else the password database, else `wine`;
/// any path components are stripped. # C: O(name)
pub fn account_name(user_env: Option<&str>) -> String {
    let name = user_env.map(str::to_owned).filter(|name| !name.is_empty()).or_else(password_name).unwrap_or_else(|| DEFAULT_USER.to_owned());
    let name = name.rsplit('/').next().unwrap_or(&name).to_owned();
    name.rsplit('\\').next().unwrap_or(&name).to_owned()
}

fn password_name() -> Option<String> {
    // SAFETY: getpwuid returns a pointer into libc's static passwd record or NULL; it is read once here.
    let entry = unsafe { libc::getpwuid(libc::getuid()) };
    if entry.is_null() { return None; }
    // SAFETY: a non-NULL passwd record carries a NUL-terminated pw_name valid until the next getpw* call.
    let name = unsafe { std::ffi::CStr::from_ptr((*entry).pw_name) };
    Some(name.to_string_lossy().into_owned())
}

fn starts_any(text: &str, prefixes: &[&str]) -> bool { prefixes.iter().any(|prefix| text.starts_with(prefix)) }

fn host_twin_exists(pairs: &[String], text: &str) -> bool {
    let Some(end) = text.find('=') else { return false; };
    pairs.iter().any(|pair| pair.strip_prefix(HOST_PREFIX).is_some_and(|rest| rest.starts_with(&text[..=end])))
}

/// String payload of a registry value; non-string types carry no variable.
fn text(value: &Value) -> Option<String> {
    if !matches!(value.kind, ValueType::String | ValueType::ExpandString) || value.data.len() % 2 != 0 { return None; }
    let units: Vec<u16> = value.data.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    let end = units.iter().position(|unit| *unit == 0).unwrap_or(units.len());
    String::from_utf16(&units[..end]).ok()
}

#[cfg(test)]
#[path = "tests/environment.rs"]
mod tests;
