//! Image-owned x86_64 Windows staging (`31e§4`): the system folder, the
//! native side every NT process starts with, the desktop entries that name
//! each program's own `.exe`, the machine and account registry units. No
//! launcher, wrapper or binfmt_misc rule: a PE is a native executable.

use std::fs;
use std::path::{Path, PathBuf};

use super::{dbg, dbg_ignore, probe_cargo, probe_cargo_bin};
mod app_config;
mod apps;
mod catalog;
mod desktop_db;
mod icon_image;
mod icon_resources;
mod icons;
mod machine;
mod payload;
mod profile;
mod programs;
mod system32;
pub(crate) use payload::verify_cached_windows;

use catalog::WINDOWS_DIR;

const IMAGE_ROOT: &str = winlayout::RUNTIME_ROOT;
const WINE_COMPAT_WINDOWS_DIR: &str = "/usr/lib/wine/x86_64-windows";
const WINE64_COMPAT_WINDOWS_DIR: &str = "/usr/lib64/wine/x86_64-windows";
const DESKTOP_DIR: &str = "/usr/share/applications";
/// Files the retired launcher path left in an image this staging reuses;
/// each is removed so no second way to start a program survives.
const RETIRED: &[&str] = &["/usr/local/bin/windows-runtime", "/usr/local/bin/windows-notepad-smoke", "/usr/local/bin/windows-exec",
    "/usr/lib/binfmt.d/oxide-windows.conf", "/etc/oxide/windows-runtime.conf", "/etc/xdg/mimeapps.list",
    "/var/lib/oxide/registry.db"];
/// Account registry service units (`31ac§3`), installed for every account's
/// service manager: the socket listens at the endpoint the kernel connects a
/// parentless start to (`winlayout::account_registry_socket`).
const USER_UNIT_DIR: &str = "/etc/systemd/user";
const USER_SOCKETS_WANTS: &str = "/etc/systemd/user/sockets.target.wants";
const ACCOUNT_REGISTRY_SOCKET_UNIT: &str = "oxide-windows-registry.socket";
const ACCOUNT_REGISTRY_SERVICE_UNIT: &str = "oxide-windows-registry.service";
/// The session desktop's display owner (`31e§6`): one per graphical session,
/// started with it by the account's service manager.
const USER_SESSION_WANTS: &str = "/etc/systemd/user/graphical-session.target.wants";
const SESSION_DESKTOP_UNIT: &str = "oxide-windows-desktop.service";
const SESSION_DESKTOP_BIN: &str = "/usr/local/bin/windows-desktop";
// The native DOS drive namespace. A drive letter directory under the DOS root
// is the drive, exactly as a prefix `dosdevices` entry is: `c` is the system
// drive whose `windows/system32` is the system folder (`system32.rs`), and
// `z` is the link to the Unix root. Nothing maps a drive letter in code.
const DOS_ROOT: &str = winlayout::DOS_ROOT;
const DOS_DRIVE_C: &str = winlayout::DOS_DRIVE_C;
const DOS_C_WINDOWS: &str = winlayout::SYSTEM_ROOT;
const DOS_DRIVE_Z: &str = winlayout::DOS_DRIVE_Z;
const UNIX_ROOT: &str = "/";

/// Stage the Windows system layout into the boot root image.
/// # C: O(cargo + Wine catalog files + debugfs writes)
pub(super) fn inject(root_img: &Path, arch: &str) -> Result<(), u8> {
    if arch != "x86_64" { eprintln!("xtask rootfs: Windows staging requires x86_64, got {arch}"); return Err(2); }
    // The Windows runtime is installed by the image compose from the
    // `oxide-wine` package this tree builds; staging copies no Windows module
    // from the build host.
    let wine = catalog::verify(root_img)?;
    let host = probe_cargo_bin("x86_64", "windows-runtime", "nt-host")?;
    let compositor = probe_cargo("x86_64", "windows-compositor")?;
    let registryd = probe_cargo_bin("x86_64", "windows-registry", "registryd")?;
    let profile_creator = probe_cargo_bin("x86_64", "windows-runtime", "windows-profile")?;
    let machine_setup = probe_cargo_bin("x86_64", "windows-runtime", "windows-setup")?;
    let session_desktop = probe_cargo_bin("x86_64", "windows-runtime", "windows-desktop")?;
    verify_elf_dependencies(root_img, &[&host, &compositor, &registryd, &profile_creator, &machine_setup, &session_desktop])?;
    // Each program's own icon goes into the image's icon theme as its entry is written.
    let mut theme = icons::Theme::load(root_img)?;
    let desktops = write_desktop_entries(root_img, &mut theme)?;
    let selected_root=format!("{IMAGE_ROOT}-{}",wine.profile);
    for dir in ["/usr/share/applications", "/usr/local/lib/oxide", DOS_ROOT, DOS_DRIVE_C, DOS_C_WINDOWS, "/usr/lib/wine", "/usr/lib64/wine", USER_UNIT_DIR, USER_SOCKETS_WANTS, USER_SESSION_WANTS, format!("{selected_root}/faudio").as_str()] { mkdir(root_img, dir)?; }
    for retired in RETIRED { let _ = dbg(root_img, &format!("rm {retired}")); }
    profile::stage(root_img, &profile_creator)?;
    machine::stage(root_img, &machine_setup)?;
    stage_file(root_img, &host, winlayout::NT_HOST, "native side", "0100755")?;
    stage_file(root_img, &compositor, "/usr/local/bin/windows-compositor", "GNOME Windows bridge", "0100755")?;
    stage_file(root_img, &registryd, "/usr/local/bin/registryd", "registryd", "0100755")?;
    stage_file(root_img, &session_desktop, SESSION_DESKTOP_BIN, "session desktop owner", "0100755")?;
    for (name, text) in [(ACCOUNT_REGISTRY_SOCKET_UNIT, account_socket_text()), (ACCOUNT_REGISTRY_SERVICE_UNIT, account_service_text()), (SESSION_DESKTOP_UNIT, session_desktop_text())] {
        let source = write_smoke(name, text)?;
        stage_file(root_img, &source, &format!("{USER_UNIT_DIR}/{name}"), name, "0100644")?;
    }
    let link = format!("{USER_SOCKETS_WANTS}/{ACCOUNT_REGISTRY_SOCKET_UNIT}");
    let _ = dbg(root_img, &format!("rm {link}"));
    dbg(root_img, &format!("symlink {link} ../{ACCOUNT_REGISTRY_SOCKET_UNIT}"))?;
    let link = format!("{USER_SESSION_WANTS}/{SESSION_DESKTOP_UNIT}");
    let _ = dbg(root_img, &format!("rm {link}"));
    dbg(root_img, &format!("symlink {link} ../{SESSION_DESKTOP_UNIT}"))?;
    for (desktop, name) in &desktops { stage_file(root_img, desktop, &format!("{DESKTOP_DIR}/{name}"), "desktop entry", "0100644")?; }
    // Preserve the Oxide-owned catalog as the source of truth while exposing
    // the conventional Wine lookup path inside the generated image.
    let _ = dbg(root_img, &format!("rm {WINE_COMPAT_WINDOWS_DIR}"));
    dbg(root_img, &format!("symlink {WINE_COMPAT_WINDOWS_DIR} {WINDOWS_DIR}"))?;
    let _ = dbg(root_img, &format!("rm {WINE64_COMPAT_WINDOWS_DIR}"));
    dbg(root_img, &format!("symlink {WINE64_COMPAT_WINDOWS_DIR} {WINDOWS_DIR}"))?;
    // system32 is machine state, not a view of the runtime directory: setup
    // rewrites runtime-marked files there, which through a link would rewrite
    // the shared runtime modules (31x§2, 31p§3).
    let system32_modules = system32::stage(root_img)?;
    // Third-party programs install on the C drive after the system folder, so
    // DXVK's and vkd3d-proton's modules replace the runtime's copies there;
    // each listed program's entry is staged only once its install is verified.
    let installed = apps::stage(root_img, &mut theme)?;
    app_config::stage(root_img)?;
    let tests = programs::stage(root_img, &mut theme)?;
    theme.commit(root_img)?;
    for (desktop, name) in installed.desktops.iter().chain(&tests.desktops) { stage_file(root_img, desktop, &format!("{DESKTOP_DIR}/{name}"), "application desktop entry", "0100644")?; }
    // The installed layers' load orders, which machine setup records as the
    // account DllOverrides (`31p§3`); none installed leaves no list.
    let _ = dbg(root_img, &format!("rm {}", winlayout::DLL_OVERRIDES));
    if !installed.overrides.is_empty() {
        let list = write_smoke("dll-overrides", &installed.overrides.iter().map(|line| format!("{line}\n")).collect::<String>())?;
        stage_file(root_img, &list, winlayout::DLL_OVERRIDES, "DLL load order list", "0100644")?;
        // debugfs reports success for a write it could not resolve (a link on the path).
        if !apps::is_regular(root_img, winlayout::DLL_OVERRIDES) { eprintln!("xtask rootfs: {} missing after staging", winlayout::DLL_OVERRIDES); return Err(2); }
    }
    // Every entry is in place: rebuild the database the desktop reads them through.
    desktop_db::refresh(root_img, DESKTOP_DIR, PE_MIME_TYPE, PE_HANDLER_FILE)?;
    let _ = dbg(root_img, &format!("rm {DOS_DRIVE_Z}"));
    dbg(root_img, &format!("symlink {DOS_DRIVE_Z} {UNIX_ROOT}"))?;
    payload::verify(root_img, &wine.version, &wine.profile)?;
    eprintln!("xtask rootfs: staged Windows system layout wine={} profile={} build={} PE_DLLS={} UNIXLIBS={} SYSTEM32={} root={}", wine.version, wine.profile, wine.build_id, wine.modules, wine.unixlibs, system32_modules, root_img.display());
    Ok(())
}

fn require_file(path: &Path, label: &str) -> Result<(), u8> { if path.is_file() && fs::metadata(path).map(|m| m.len() > 0).unwrap_or(false) { Ok(()) } else { eprintln!("xtask rootfs: {label} missing or empty at {}", path.display()); Err(2) } }
fn stage_file(image: &Path, source: &Path, destination: &str, label: &str, mode: &str) -> Result<(), u8> { require_file(source, label)?; let _ = dbg(image, &format!("rm {destination}")); dbg(image, &format!("write {} {destination}", source.display()))?; dbg(image, &format!("sif {destination} mode {mode}")) }
fn mkdir(image: &Path, path: &str) -> Result<(), u8> {
    // debugfs returns success for `stat` even when it prints "File not found",
    // so a stat-first existence test silently skipped every missing parent.
    // mkdir is idempotent for this staging boundary: tolerate EEXIST and let
    // the ordered list above establish each parent before its children.
    dbg_ignore(image, &format!("mkdir {path}"));
    Ok(())
}

fn verify_elf_dependencies(image: &Path, roots: &[&PathBuf]) -> Result<(), u8> {
    let temporary = Path::new("target/smoke");
    fs::create_dir_all(temporary).map_err(|_| 1u8)?;
    let mut command = std::process::Command::new("python3");
    command.arg("tools/windows-rootfs-elf-check.py").arg("--image").arg(image)
        .arg("--temp-dir").arg(temporary);
    for root in roots { command.arg("--elf").arg(root); }
    match command.status() {
        Ok(status) if status.success() => Ok(()),
        _ => { eprintln!("xtask rootfs: Windows runtime ELF dependency gate failed before staging"); Err(2) }
    }
}

/// `(file, name, comment, program, categories)`: one desktop entry per
/// shipped program the desktop offers. Each runs the program's own file in
/// the system folder (`31e§1`); the copies there are executable.
const DESKTOP_ENTRIES: &[(&str, &str, &str, &str, &str)] = &[
    ("oxide-notepad.desktop", "Oxide Notepad", "Edit text with Windows Notepad", "notepad.exe", "Utility;TextEditor;"),
    ("oxide-wordpad.desktop", "Oxide WordPad", "Edit documents with Windows WordPad", "wordpad.exe", "Office;WordProcessor;"),
    ("oxide-winemine.desktop", "Oxide Minesweeper", "Play Windows Minesweeper", "winemine.exe", "Game;LogicGame;"),
    ("oxide-regedit.desktop", "Oxide Registry Editor", "Browse the Windows registry", "regedit.exe", "System;"),
    ("oxide-winecfg.desktop", "Oxide Wine Configuration", "Configure the Windows runtime", "winecfg.exe", "Settings;System;"),
    ("oxide-winefile.desktop", "Oxide File Manager", "Browse files with the Windows file manager", "winefile.exe", "System;FileManager;"),
    ("oxide-taskmgr.desktop", "Oxide Task Manager", "Show Windows processes and performance", "taskmgr.exe", "System;Monitor;"),
];

/// One entry's text: `Exec` names the program file, `Path` the system folder.
/// # C: O(entry)
fn desktop_entry(name: &str, comment: &str, program: &str, categories: &str) -> String {
    format!("[Desktop Entry]\nType=Application\nName={name}\nComment={comment}\nExec={}/{program}\nPath={}\nTerminal=false\nCategories={categories}\n",
        winlayout::SYSTEM32, winlayout::SYSTEM32)
}

/// The handler a file manager opens a Windows executable with: the PE MIME
/// type, executed as the file itself (the kernel runs PE natively, `31e§1`).
/// A desktop entry's `Exec` must start with a program the desktop library
/// can find, so the file is handed to `env`, which execs it unchanged.
const PE_HANDLER_FILE: &str = "oxide-windows-executable.desktop";
const PE_MIME_TYPE: &str = "application/x-ms-dos-executable";

/// # C: O(1)
fn pe_handler_entry() -> String {
    format!("[Desktop Entry]\nType=Application\nName=Windows Program\nComment=Run a Windows program\nExec=env %f\nMimeType={PE_MIME_TYPE};\nNoDisplay=true\nTerminal=false\n")
}

/// Entries for the shipped programs, each naming the icon the program's
/// catalog module carries, and the PE handler. # C: O(entries * module bytes)
fn write_desktop_entries(image: &Path, theme: &mut icons::Theme) -> Result<Vec<(PathBuf, &'static str)>, u8> {
    fs::create_dir_all("target/smoke").map_err(|_| 1u8)?;
    let mut entries = Vec::new();
    for (file, name, comment, program, categories) in DESKTOP_ENTRIES {
        let text = desktop_entry(name, comment, program, categories);
        let Some(pe) = catalog::read_image_bytes(image, &format!("{WINDOWS_DIR}/{program}")) else { eprintln!("xtask rootfs: {WINDOWS_DIR}/{program} absent: {file} names no icon"); entries.push((*file, text)); continue };
        entries.push((*file, theme.entry_icon(&text, file.trim_end_matches(apps::DESKTOP_SUFFIX), &pe)?));
    }
    entries.into_iter().chain([(PE_HANDLER_FILE, pe_handler_entry())]).map(|(file, text)| {
        let path = PathBuf::from("target/smoke").join(file);
        fs::write(&path, text).map_err(|_| 1u8)?;
        Ok((path, file))
    }).collect()
}
fn write_smoke(name: &str, text: &str) -> Result<PathBuf, u8> {
    let path = PathBuf::from("target/smoke").join(name);
    fs::create_dir_all("target/smoke").map_err(|_| 1u8)?;
    fs::write(&path, text).map_err(|_| 1u8)?;
    Ok(path)
}

/// One account's registry endpoint, private to the account.
fn account_socket_text() -> &'static str {
    "[Unit]\nDescription=Windows account registry socket\n\n\
     [Socket]\nListenStream=%t/oxide/registry.sock\nSocketMode=0600\nDirectoryMode=0700\n\n\
     [Install]\nWantedBy=sockets.target\n"
}

/// The account's HKCU service over its own database, forwarding machine roots.
fn account_service_text() -> &'static str {
    "[Unit]\nDescription=Windows account registry service\nRequires=oxide-windows-registry.socket\n\n\
     [Service]\nExecStart=/usr/local/bin/registryd %t/oxide/registry.sock %S/oxide/registry.db\nStateDirectory=oxide\nStateDirectoryMode=0700\n"
}

/// The session desktop's display owner: one per graphical session, bound for
/// its lifetime. The service manager restarts it when its display goes, with
/// no start limit: the session's desktop has no other display. `Type=notify`:
/// the unit is active once the display is bound, not once the owner runs.
fn session_desktop_text() -> &'static str {
    "[Unit]\nDescription=Windows session desktop display\nPartOf=graphical-session.target\nAfter=graphical-session.target\nStartLimitIntervalSec=0\n\n\
     [Service]\nType=notify\nExecStart=/usr/local/bin/windows-desktop\nRestart=on-failure\nRestartSec=2\n\n\
     [Install]\nWantedBy=graphical-session.target\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each entry runs a program file in the system folder; nothing names a
    /// launcher or wrapper.
    #[test]
    fn desktop_entries_exec_each_programs_own_file_in_the_system_folder() {
        for (_, name, comment, program, categories) in DESKTOP_ENTRIES {
            let text = desktop_entry(name, comment, program, categories);
            let exec = text.lines().find_map(|line| line.strip_prefix("Exec=")).unwrap();
            assert_eq!(exec, format!("/windows/c/windows/system32/{program}"));
            assert!(program.ends_with(".exe") && !exec.contains(' '), "{exec}");
            assert!(text.contains("\nPath=/windows/c/windows/system32\n") && text.contains("\nTerminal=false\n"));
        }
        assert!(DESKTOP_ENTRIES.iter().any(|(file, ..)| *file == "oxide-notepad.desktop"));
    }

    /// A file manager opens a `.exe` by executing the file itself: the
    /// entry claims the PE MIME type and passes only the file to `env`.
    #[test]
    fn the_pe_handler_executes_the_opened_file_itself() {
        let text = pe_handler_entry();
        assert!(text.contains("\nMimeType=application/x-ms-dos-executable;\n"));
        assert_eq!(text.lines().find_map(|line| line.strip_prefix("Exec=")), Some("env %f"));
        assert!(text.contains("\nNoDisplay=true\n"));
        assert!(!text.contains("notepad") && !text.contains("windows-exec"));
    }

    /// The retired start path is removed from a reused image, and nothing
    /// staged names it.
    #[test]
    fn staging_removes_the_retired_launcher_and_registers_no_binfmt_rule() {
        for path in ["/usr/local/bin/windows-runtime", "/usr/local/bin/windows-notepad-smoke", "/usr/local/bin/windows-exec", "/usr/lib/binfmt.d/oxide-windows.conf"] {
            assert!(RETIRED.contains(&path), "{path}");
        }
        let source = include_str!("windows_notepad.rs").split("#[cfg(test)]").next().unwrap();
        assert!(!source.contains("binfmt_misc register") && !source.contains("--launch"));
    }

    /// The account endpoint the units listen on is the one the kernel
    /// connects an account's parentless start to.
    #[test]
    fn account_registry_units_listen_where_the_kernel_connects() {
        let mut out = [0u8; 64];
        let len = winlayout::account_registry_socket(1000, &mut out);
        let expected = std::str::from_utf8(&out[..len]).unwrap();
        assert_eq!(expected, format!("/run/user/1000/{}", winlayout::ACCOUNT_REGISTRY_SOCKET));
        assert!(account_socket_text().contains(&format!("ListenStream=%t/{}\n", winlayout::ACCOUNT_REGISTRY_SOCKET)));
        assert!(account_service_text().contains("ExecStart=/usr/local/bin/registryd %t/oxide/registry.sock %S/oxide/registry.db\n"));
    }

    /// One display owner per graphical session runs the staged owner; no
    /// desktop entry or start binds a display of its own.
    #[test]
    fn the_session_desktop_owner_starts_with_the_graphical_session() {
        let text = session_desktop_text();
        assert!(text.contains(&format!("ExecStart={SESSION_DESKTOP_BIN}\n")));
        assert!(text.contains("WantedBy=graphical-session.target\n") && text.contains("PartOf=graphical-session.target\n"));
        // Active means bound: a start ordered after the unit has a display.
        assert!(text.contains("[Service]\nType=notify\n"));
        assert!(USER_SESSION_WANTS.ends_with("graphical-session.target.wants"));
    }

    /// Nothing in staging may read a Wine the build host installed.
    #[test]
    fn staging_reads_no_host_wine_path_and_takes_no_wine_path_from_the_environment() {
        let source = include_str!("windows_notepad.rs").split("#[cfg(test)]").next().unwrap();
        for host in ["/usr/share/wine", "OXIDE_WINE_RUNTIME_ROOT", "OXIDE_WINE_NTDLL", "OXIDE_WINE_WIN32U", "OXIDE_WINE_NLS"] {
            assert!(!source.contains(host), "staging must not name {host}");
        }
        for guest in [WINE_COMPAT_WINDOWS_DIR, WINE64_COMPAT_WINDOWS_DIR] {
            let quoted = format!("\"{guest}\"");
            assert_eq!(source.matches(&quoted).count(), 1, "{guest} may only be the guest symlink constant");
        }
        assert!(!source.contains("var_os(\"OXIDE_WINE"), "no Wine path may enter through the environment");
    }
}

#[cfg(test)]
#[path = "windows_notepad/tests/icon_fixture.rs"]
mod icon_fixture;
