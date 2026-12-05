//! Machine scope of the Windows runtime (`31x§2`, `31ac§3`): the machine
//! configuration directory, the system registry service and the machine
//! setup that fills it at every boot before any account session.

use std::fs;
use std::path::{Path, PathBuf};

use super::dbg;

/// Machine configuration directory: machine hive, Default user hive, the
/// installer's record. Root-owned and listable, never account-writable.
pub(super) const CONFIG_DIR: &str = winlayout::MACHINE_CONFIG_DIR;
const CONFIG_DIR_MODE: &str = "040755";
pub(super) const SETUP_BIN: &str = "/usr/local/bin/windows-setup";
const UNIT_DIR: &str = "/etc/systemd/system";
const DROPIN_DIR: &str = "/etc/systemd/system/user@.service.d";
pub(super) const REGISTRY_SOCKET_UNIT: &str = "oxide-windows-registry.socket";
pub(super) const REGISTRY_SERVICE_UNIT: &str = "oxide-windows-registry.service";
pub(super) const SETUP_UNIT: &str = "oxide-windows-setup.service";
const DROPIN: &str = "50-oxide-windows-setup.conf";
/// `(wants directory, unit)`: the socket listens from early boot; setup runs
/// at every boot whether or not anyone logs in.
const ENABLED: &[(&str, &str)] = &[
    ("/etc/systemd/system/sockets.target.wants", REGISTRY_SOCKET_UNIT),
    ("/etc/systemd/system/multi-user.target.wants", SETUP_UNIT),
];

/// Stage the configuration directory, the setup program and the units.
/// # C: O(debugfs writes)
pub(super) fn stage(image: &Path, setup: &Path) -> Result<(), u8> {
    for dir in ["/var", "/var/lib", "/var/lib/oxide", CONFIG_DIR] { super::mkdir(image, dir)?; }
    for attribute in [format!("mode {CONFIG_DIR_MODE}"), "uid 0".into(), "gid 0".into()] { dbg(image, &format!("sif {CONFIG_DIR} {attribute}"))?; }
    for dir in ["/usr", "/usr/local", "/usr/local/bin", "/etc", "/etc/systemd", UNIT_DIR, DROPIN_DIR] { super::mkdir(image, dir)?; }
    super::stage_file(image, setup, SETUP_BIN, "Windows machine setup", "0100755")?;
    for (name, text) in [(REGISTRY_SOCKET_UNIT, socket_text()), (REGISTRY_SERVICE_UNIT, registry_text()), (SETUP_UNIT, setup_text())] {
        let source = write(name, text)?;
        super::stage_file(image, &source, &format!("{UNIT_DIR}/{name}"), name, "0100644")?;
    }
    let dropin = write(DROPIN, dropin_text())?;
    super::stage_file(image, &dropin, &format!("{DROPIN_DIR}/{DROPIN}"), "user manager setup requirement", "0100644")?;
    for (wants, unit) in ENABLED {
        super::mkdir(image, wants)?;
        let link = format!("{wants}/{unit}");
        let _ = dbg(image, &format!("rm {link}"));
        dbg(image, &format!("symlink {link} ../{unit}"))?;
    }
    Ok(())
}

fn write(name: &str, text: &str) -> Result<PathBuf, u8> {
    let path = PathBuf::from("target/smoke").join(name);
    fs::create_dir_all("target/smoke").map_err(|_| 1u8)?;
    fs::write(&path, text).map_err(|_| 1u8)?;
    Ok(path)
}

/// The system endpoint exists before any service that connects to it; every
/// account may connect, the service decides by peer credentials.
pub(super) fn socket_text() -> &'static str {
    "[Unit]\nDescription=Windows machine registry socket\n\n\
     [Socket]\nListenStream=/run/oxide/windows/registry.sock\nSocketMode=0666\nDirectoryMode=0755\n\n\
     [Install]\nWantedBy=sockets.target\n"
}

pub(super) fn registry_text() -> &'static str {
    "[Unit]\nDescription=Windows machine registry service\nRequires=oxide-windows-registry.socket\n\
     After=local-fs.target oxide-windows-registry.socket\nBefore=oxide-windows-setup.service systemd-user-sessions.service\n\n\
     [Service]\nExecStart=/usr/local/bin/registryd --machine\n"
}

/// Root service at every boot; the installer's record decides the install.
/// Ready once the install is exported; it keeps running because it serves
/// the setup account's HKCU to the machine services the install started.
/// The start wait is unbounded: an install that is still working is not a
/// failure, and the unit stays the one owner of that wait.
pub(super) fn setup_text() -> &'static str {
    "[Unit]\nDescription=Windows machine setup\nRequires=oxide-windows-registry.socket\nWants=oxide-windows-registry.service\n\
     After=local-fs.target oxide-windows-registry.socket oxide-windows-registry.service\nBefore=systemd-user-sessions.service\n\n\
     [Service]\nType=notify\nTimeoutStartSec=infinity\nExecStart=/usr/local/bin/windows-setup\n\n\
     [Install]\nWantedBy=multi-user.target\n"
}

/// No account's user manager starts before the machine is set up.
pub(super) fn dropin_text() -> &'static str {
    "[Unit]\nRequires=oxide-windows-setup.service\nAfter=oxide-windows-setup.service\n"
}

#[cfg(test)]
#[path = "machine_tests.rs"]
mod tests;
