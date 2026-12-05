//! A parentless process's two environments (`31e§5`). The native side's Unix
//! environment is the exec's `envp` with the launch variables applied; the
//! PEB's Windows block is a translation of it layered as the Unix-side loader
//! builds it: host variables (special names renamed `WINE_HOST_*`, ignored
//! names dropped), then loader-owned dynamic variables. The registry layer
//! follows in the new process, at init (`windows-runtime`
//! `initial_environment`). A later layer replaces an earlier entry; names
//! compare case-insensitively and the old entry is removed before the new one
//! is appended.

use alloc::{borrow::ToOwned, format, string::String, vec::Vec};

/// Host names renamed `WINE_HOST_<name>` because Windows owns them.
const SPECIAL: &[&str] = &["PATH=", "PWD=", "HOME=", "TEMP=", "TMP=", "TMPDIR=", "XDG_"];
/// Host names never imported.
const IGNORED: &[&str] = &["NIXPKGS_", "QT_", "SDL_AUDIODRIVER=", "SDL_AUDIO_DRIVER=", "SDL_VIDEODRIVER=", "SDL_VIDEO_DRIVER=", "WAYLAND_DISPLAY=", "VK_"];
const HOST_PREFIX: &str = "WINE_HOST_";
const WINE_PREFIX: &str = "WINE";
/// Account name when the environment names none.
const DEFAULT_USER: &str = "wine";
const SYSTEM_DRIVE: &str = "C:";
const SYSTEM_ROOT: &str = "C:\\windows";
/// Runtime module directory list: one entry, then the terminating name.
const DLL_DIR_FIRST: &str = "WINEDLLDIR0";
const DLL_DIR_END: &str = "WINEDLLDIR1";

/// Unix variables every parentless start sets for its native side: the
/// configuration directory, the architecture, and the Unix library directory
/// the native side's dynamic loader searches.
pub const LAUNCH_VARIABLES: [(&str, &str); 3] = [
    ("WINEPREFIX", winlayout::MACHINE_CONFIG_DIR),
    ("WINEARCH", "win64"),
    ("LD_LIBRARY_PATH", winlayout::UNIXLIB_DIR),
];

/// The native side's Unix environment: `envp` entries in order (malformed
/// entries skipped), then each launch variable replacing any entry of its
/// name. # C: O(envp bytes)
pub fn unix_environment(envp: &[Vec<u8>]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut vars: Vec<(Vec<u8>, Vec<u8>)> = envp.iter().filter_map(|entry| {
        let eq = entry.iter().position(|byte| *byte == b'=')?;
        (eq != 0).then(|| (entry[..eq].to_vec(), entry[eq + 1..].to_vec()))
    }).collect();
    for (name, value) in LAUNCH_VARIABLES {
        vars.retain(|(key, _)| key.as_slice() != name.as_bytes());
        vars.push((name.as_bytes().to_vec(), value.as_bytes().to_vec()));
    }
    vars
}

/// Account name the loader publishes: `USER`, else `LOGNAME`, else `wine`;
/// any path components stripped. # C: O(name)
pub fn account_name(unix: &[(Vec<u8>, Vec<u8>)]) -> String {
    let find = |name: &[u8]| unix.iter().find(|(key, value)| key.as_slice() == name && !value.is_empty())
        .map(|(_, value)| String::from_utf8_lossy(value).into_owned());
    let name = find(b"USER").or_else(|| find(b"LOGNAME")).unwrap_or_else(|| DEFAULT_USER.to_owned());
    let name = name.rsplit('/').next().unwrap_or(&name).to_owned();
    name.rsplit('\\').next().unwrap_or(&name).to_owned()
}

/// Loader directories as NT names (`\??\X:\...`); `None` withdraws the variable.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LoaderNames { pub data_dir: Option<String>, pub home_dir: Option<String>, pub config_dir: Option<String>, pub dll_dir: Option<String> }

/// Ordered `NAME=value` list with case-insensitive replacement.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Environment { entries: Vec<(String, String)> }

impl Environment {
    /// Import the host layer. Names starting `WINE` whose remainder is special
    /// or ignored lose the prefix; ignored names are dropped; a name with a
    /// `WINE_HOST_` twin is dropped; special names gain `WINE_HOST_`.
    /// # C: O(host bytes²) for the twin check
    pub fn from_host(host: &[(Vec<u8>, Vec<u8>)]) -> Self {
        let pairs: Vec<String> = host.iter().map(|(name, value)| {
            let mut text = String::from_utf8_lossy(name).into_owned();
            text.push('='); text.push_str(&String::from_utf8_lossy(value)); text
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
    #[cfg(test)]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
    }

    /// Loader-owned variables: the loader directories, the account name and
    /// the system drive and root. `WINEDLLDIR1` is removed, ending the list.
    /// # C: O(entries)
    pub fn add_dynamic(&mut self, user: &str, names: &LoaderNames) {
        for (name, value) in [("WINEDATADIR", &names.data_dir), ("WINEHOMEDIR", &names.home_dir), ("WINECONFIGDIR", &names.config_dir), (DLL_DIR_FIRST, &names.dll_dir)] {
            self.set(name, value.as_deref());
        }
        self.set(DLL_DIR_END, None);
        self.set("WINEUSERNAME", Some(user));
        self.set("SystemDrive", Some(SYSTEM_DRIVE));
        self.set("SystemRoot", Some(SYSTEM_ROOT));
    }

    /// # C: O(1)
    pub fn entries(&self) -> &[(String, String)] { &self.entries }
}

fn starts_any(text: &str, prefixes: &[&str]) -> bool { prefixes.iter().any(|prefix| text.starts_with(prefix)) }

fn host_twin_exists(pairs: &[String], text: &str) -> bool {
    let Some(end) = text.find('=') else { return false; };
    pairs.iter().any(|pair| pair.strip_prefix(HOST_PREFIX).is_some_and(|rest| rest.starts_with(&text[..=end])))
}

