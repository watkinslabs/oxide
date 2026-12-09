//! Machine scope of the Windows runtime (`31x§2`, `31ac§3`): the machine
//! configuration directory, the system registry service and the machine
//! setup that fills it at every boot before any account session.

use std::path::Path;

use super::tree::Tree;

/// Machine configuration directory: machine hive, Default user hive, the
/// installer's record. Root-owned and listable, never account-writable.
pub(super) const CONFIG_DIR: &str = winlayout::MACHINE_CONFIG_DIR;
const CONFIG_DIR_MODE: u32 = 0o755;
pub(super) const SETUP_BIN: &str = "/usr/local/bin/windows-setup";
pub(super) const REGISTRY_SOCKET_UNIT: &str = "oxide-windows-registry.socket";
pub(super) const REGISTRY_SERVICE_UNIT: &str = "oxide-windows-registry.service";
pub(super) const SETUP_UNIT: &str = "oxide-windows-setup.service";
pub(super) const DROPIN: &str = "50-oxide-windows-setup.conf";

/// Add the configuration directory, the setup program and the units.
/// # C: O(1)
pub(super) fn add(tree: &mut Tree, setup: &Path) -> Result<(), u8> {
    tree.dir(CONFIG_DIR, CONFIG_DIR_MODE, 0);
    tree.file(SETUP_BIN, setup.to_path_buf(), super::runtime::EXEC_MODE);
    for (name, text) in [(REGISTRY_SOCKET_UNIT, socket_text()), (REGISTRY_SERVICE_UNIT, registry_text()), (SETUP_UNIT, setup_text())] {
        super::runtime::unit(tree, super::runtime::SYSTEM_UNIT_DIR, name, text)?;
    }
    super::runtime::unit(tree, super::runtime::USER_MANAGER_DROPIN_DIR, DROPIN, dropin_text())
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
