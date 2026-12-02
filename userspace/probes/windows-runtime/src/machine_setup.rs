//! Machine setup (`31x§2`): root runs the shipped installer at every boot
//! against the machine configuration directory and machine hive, with the
//! setup account's own HKCU served beside it, then exports that HKCU as the
//! Default user hive (`31ac§3`). Whether the `wine.inf` install runs is the
//! installer's decision from `.update-timestamp`; no record is kept here.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Image configuration naming the runtime inputs every launch uses.
pub const CONFIG_FILE: &str = "/etc/oxide/windows-runtime.conf";
/// Setup account's HKCU database, beside the machine hive.
pub const SETUP_DATABASE: &str = "/var/lib/oxide/windows/setup-user.db";
/// Setup account's registry endpoint, private to root.
pub const SETUP_SOCKET: &str = "/run/oxide/windows/setup/registry.sock";
pub const SETUP_SOCKET_DIR_MODE: u32 = 0o700;
/// Launcher that runs the setup process.
pub const LAUNCHER: &str = "/usr/local/bin/windows-runtime";
/// Launch architecture of the setup process.
const ARCH: &str = "x86_64";

/// Runtime inputs from the image configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeConfig { pub config_dir: PathBuf, pub runtime: PathBuf, pub dll_catalog: PathBuf, pub unixlib: PathBuf, pub nls: PathBuf }

#[derive(Debug, Eq, PartialEq)]
pub enum ConfigError { Missing(&'static str), Relative(&'static str), Malformed(usize) }

impl RuntimeConfig {
    /// Parse `NAME=value` lines; blank and `#` lines are skipped, the last
    /// assignment of a name wins, as the shell that also reads the file does.
    /// Every input must be present and absolute. # C: O(text)
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let mut values: Vec<(&str, &str)> = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') { continue; }
            let Some((name, value)) = line.split_once('=') else { return Err(ConfigError::Malformed(index + 1)) };
            values.push((name, value));
        }
        let get = |name: &'static str| -> Result<PathBuf, ConfigError> {
            let value = values.iter().rev().find(|(key, _)| *key == name).map(|(_, value)| *value).ok_or(ConfigError::Missing(name))?;
            let path = PathBuf::from(value);
            if path.is_absolute() { Ok(path) } else { Err(ConfigError::Relative(name)) }
        };
        Ok(Self {
            config_dir: get("OXIDE_WINDOWS_CONFIG_DIR")?, runtime: get("OXIDE_WINDOWS_RUNTIME")?,
            dll_catalog: get("OXIDE_WINDOWS_DLL_CATALOG")?, unixlib: get("OXIDE_WINDOWS_UNIXLIB")?, nls: get("OXIDE_WINDOWS_NLS")?,
        })
    }

    /// The setup launch for the setup account's registry endpoint: the same
    /// launch a session's setup makes, with the machine configuration
    /// directory. # C: O(args)
    pub fn setup_command(&self, socket: &Path, database: &Path) -> Vec<OsString> {
        let session: Vec<OsString> = [Path::new(ARCH), &self.config_dir, &self.runtime, &self.dll_catalog, &self.unixlib, &self.nls, socket, database]
            .into_iter().map(|path| path.as_os_str().to_owned()).collect();
        crate::bootstrap::setup_command(&session).unwrap_or_default()
    }
}

#[cfg(test)]
#[path = "tests/machine_setup.rs"]
mod tests;
