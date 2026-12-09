//! The installed Windows runtime layout (`31e§4`), its one owner: the
//! native side every NT process starts with, the registry service, machine
//! setup and profile creation with their units and presets, the session
//! desktop owner, the DOS drive tree with the machine system folder, and the
//! desktop entries. The dev image staging writes this tree into a root image;
//! the package export hands it to the `oxide-windows-runtime` package.
use std::fs;
use std::path::{Path, PathBuf};

use super::icons::Theme;
use super::tree::Tree;
use super::{entries, machine, profile, system32};

pub(super) const EXEC_MODE: u32 = 0o755;
const DATA_MODE: u32 = 0o644;
const DIR_MODE: u32 = 0o755;
/// Vendor unit directories; enablement is a preset, applied on install.
pub(super) const SYSTEM_UNIT_DIR: &str = "/usr/lib/systemd/system";
pub(super) const USER_UNIT_DIR: &str = "/usr/lib/systemd/user";
pub(super) const USER_MANAGER_DROPIN_DIR: &str = "/usr/lib/systemd/system/user@.service.d";
pub(super) const SYSTEM_PRESET: &str = "/usr/lib/systemd/system-preset/80-oxide-windows.preset";
pub(super) const USER_PRESET: &str = "/usr/lib/systemd/user-preset/80-oxide-windows.preset";
/// Admin unit directories a preset's enablement links land in.
pub(super) const SYSTEM_ADMIN_DIR: &str = "/etc/systemd/system";
pub(super) const USER_ADMIN_DIR: &str = "/etc/systemd/user";
const WORK: &str = "target/smoke/windows-runtime";
/// Application directory sizes of the freedesktop `hicolor` theme index.
const HICOLOR_APP_SIZES: [u32; 13] = [16, 22, 24, 32, 36, 48, 64, 72, 96, 128, 192, 256, 512];
const NT_HOST: &str = winlayout::NT_HOST;
const COMPOSITOR_BIN: &str = "/usr/local/bin/windows-compositor";
const REGISTRYD_BIN: &str = "/usr/local/bin/registryd";
pub(super) const SESSION_DESKTOP_BIN: &str = "/usr/local/bin/windows-desktop";
pub(super) const ACCOUNT_REGISTRY_SOCKET_UNIT: &str = "oxide-windows-registry.socket";
pub(super) const ACCOUNT_REGISTRY_SERVICE_UNIT: &str = "oxide-windows-registry.service";
pub(super) const SESSION_DESKTOP_UNIT: &str = "oxide-windows-desktop.service";
/// The conventional Wine module lookup paths, links to the runtime catalog.
const WINE_COMPAT_LINKS: [&str; 2] = ["/usr/lib/wine/x86_64-windows", "/usr/lib64/wine/x86_64-windows"];
/// Owned directories, parents first: the DOS drive tree (`c` is the system
/// drive), the machine state parent and the compatibility link parents.
const OWNED_DIRS: [&str; 7] = [winlayout::DOS_ROOT, winlayout::DOS_DRIVE_C, winlayout::SYSTEM_ROOT, "/var/lib/oxide", "/usr/lib/wine", "/usr/lib64/wine", "/usr/local/lib/oxide"];

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Scope { System, User }
/// `(manager, unit, target its [Install] section names)`: every unit the
/// presets enable. The machine registry socket listens from early boot,
/// machine setup runs at every boot, each account's registry socket and
/// session desktop owner start with that account's manager and session.
pub(super) const ENABLED: &[(Scope, &str, &str)] = &[
    (Scope::System, machine::REGISTRY_SOCKET_UNIT, "sockets.target"),
    (Scope::System, machine::SETUP_UNIT, "multi-user.target"),
    (Scope::User, ACCOUNT_REGISTRY_SOCKET_UNIT, "sockets.target"),
    (Scope::User, SESSION_DESKTOP_UNIT, "graphical-session.target"),
];

/// The staged layout and what the dev staging checks after writing it.
pub(super) struct Runtime { pub tree: Tree, pub binaries: Vec<PathBuf>, pub system32: Vec<String>, pub icons: Vec<String> }

/// Build the runtime programs and lay out the tree over host catalog
/// `catalog` (the runtime's `x86_64-windows`); `owned` are the system-folder
/// modules installed applications own. # C: O(cargo + catalog)
pub(super) fn build(catalog: &Path, owned: &[String]) -> Result<Runtime, u8> {
    let bin = |package: &str, binary: &str| super::super::probe_cargo_bin("x86_64", package, binary);
    let host = bin("windows-runtime", "nt-host")?;
    let compositor = bin("windows-compositor", "windows-compositor")?;
    let registryd = bin("windows-registry", "registryd")?;
    let creator = bin("windows-runtime", "windows-profile")?;
    let setup = bin("windows-runtime", "windows-setup")?;
    let desktop = bin("windows-runtime", "windows-desktop")?;
    let work = Path::new(WORK);
    let _ = fs::remove_dir_all(work);
    fs::create_dir_all(work).map_err(|_| 1u8)?;
    let mut tree = Tree::default();
    for dir in OWNED_DIRS { tree.dir(dir, DIR_MODE, 0); }
    let system32 = system32::add(&mut tree, catalog, owned)?;
    tree.link(winlayout::DOS_DRIVE_Z, "/");
    profile::add(&mut tree, &creator)?;
    machine::add(&mut tree, &setup)?;
    for (path, source) in [(NT_HOST, &host), (COMPOSITOR_BIN, &compositor), (REGISTRYD_BIN, &registryd), (SESSION_DESKTOP_BIN, &desktop)] { tree.file(path, source.clone(), EXEC_MODE); }
    for (name, text) in [(ACCOUNT_REGISTRY_SOCKET_UNIT, account_socket_text()), (ACCOUNT_REGISTRY_SERVICE_UNIT, account_service_text()), (SESSION_DESKTOP_UNIT, session_desktop_text())] {
        unit(&mut tree, USER_UNIT_DIR, name, text)?;
    }
    for (path, scope) in [(SYSTEM_PRESET, Scope::System), (USER_PRESET, Scope::User)] { text_file(&mut tree, path, &preset_text(scope))?; }
    let mut theme = Theme::at(work.join("hicolor"), HICOLOR_APP_SIZES.to_vec());
    entries::add(&mut tree, catalog, &mut theme, &work.join("entries"))?;
    let icons: Vec<String> = theme.added().to_vec();
    for rel in &icons { tree.file(&format!("{}/{rel}", super::icons::THEME_DIR), work.join("hicolor").join(rel), DATA_MODE); }
    for link in WINE_COMPAT_LINKS { tree.link(link, winlayout::PE_MODULE_DIR); }
    Ok(Runtime { tree, binaries: vec![host, compositor, registryd, creator, setup, desktop], system32, icons })
}

/// Add unit `name` with `text` under `dir`. # C: O(text)
pub(super) fn unit(tree: &mut Tree, dir: &str, name: &str, text: &str) -> Result<(), u8> { text_file(tree, &format!("{dir}/{name}"), text) }

fn text_file(tree: &mut Tree, path: &str, text: &str) -> Result<(), u8> {
    let host = Path::new(WORK).join("files").join(path.trim_start_matches('/'));
    fs::create_dir_all(host.parent().ok_or(2u8)?).map_err(|_| 1u8)?;
    fs::write(&host, text).map_err(|_| 1u8)?;
    tree.file(path, host, DATA_MODE);
    Ok(())
}

/// One preset file per manager: an `enable` line per unit it starts.
/// # C: O(units)
pub(super) fn preset_text(scope: Scope) -> String {
    ENABLED.iter().filter(|(of, ..)| *of == scope).map(|(_, unit, _)| format!("enable {unit}\n")).collect()
}

/// `(link, unit file)` each enabled unit's preset leaves: the target's
/// `.wants` link in the admin directory naming the vendor unit. # C: O(units)
pub(super) fn enablement_links() -> Vec<(String, String)> {
    ENABLED.iter().map(|(scope, unit, target)| {
        let (admin, vendor) = match scope { Scope::System => (SYSTEM_ADMIN_DIR, SYSTEM_UNIT_DIR), Scope::User => (USER_ADMIN_DIR, USER_UNIT_DIR) };
        (format!("{admin}/{target}.wants/{unit}"), format!("{vendor}/{unit}"))
    }).collect()
}

/// One account's registry endpoint, private to the account.
pub(super) fn account_socket_text() -> &'static str {
    "[Unit]\nDescription=Windows account registry socket\n\n\
     [Socket]\nListenStream=%t/oxide/registry.sock\nSocketMode=0600\nDirectoryMode=0700\n\n\
     [Install]\nWantedBy=sockets.target\n"
}

/// The account's HKCU service over its own database, forwarding machine roots.
pub(super) fn account_service_text() -> &'static str {
    "[Unit]\nDescription=Windows account registry service\nRequires=oxide-windows-registry.socket\n\n\
     [Service]\nExecStart=/usr/local/bin/registryd %t/oxide/registry.sock %S/oxide/registry.db\nStateDirectory=oxide\nStateDirectoryMode=0700\n"
}

/// The session desktop's display owner: one per graphical session, bound for
/// its lifetime. The service manager restarts it when its display goes, with
/// no start limit: the session's desktop has no other display. `Type=notify`:
/// the unit is active once the display is bound, not once the owner runs.
pub(super) fn session_desktop_text() -> &'static str {
    "[Unit]\nDescription=Windows session desktop display\nPartOf=graphical-session.target\nAfter=graphical-session.target\nStartLimitIntervalSec=0\n\n\
     [Service]\nType=notify\nExecStart=/usr/local/bin/windows-desktop\nRestart=on-failure\nRestartSec=2\n\n\
     [Install]\nWantedBy=graphical-session.target\n"
}

#[cfg(test)]
#[path = "tests/runtime.rs"]
mod tests;
