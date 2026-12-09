//! Module manifest: x86_64 Windows staging (`31e§4`). `runtime` owns the
//! installed runtime layout (`tree` is its writer-neutral form); `inject`
//! writes it into a dev root image, `export` hands it to the
//! `oxide-windows-runtime` package build. Children: `tree` (staged tree and
//! its debugfs, host and file-list writers), `runtime` (the layout),
//! `machine`/`profile` (machine and profile scope units), `system32` (the
//! machine system folder), `entries` (runtime desktop entries), `icons`/
//! `icon_image`/`icon_resources` (program icons), `apps`/`app_config`/
//! `programs` (dev-image applications and test programs), `desktop_db`
//! (the dev image's desktop database), `catalog`/`payload` (provenance and
//! payload gates), `setup_state` (a set-up image's machine state for the package), `export` (package artifact).
use std::fs;
use std::path::{Path, PathBuf};

use super::{dbg, dbg_ignore};
mod app_config;
mod apps;
mod catalog;
mod desktop_db;
mod entries;
mod export;
mod icon_image;
mod icon_resources;
mod icons;
mod machine;
mod payload;
mod profile;
mod programs;
mod runtime;
mod setup_state;
mod system32;
mod tree;
pub(crate) use export::cmd_windows_runtime;
pub(crate) use payload::verify_cached_windows;

use catalog::WINDOWS_DIR;

/// Files earlier stagings left in an image this staging reuses: the retired
/// launcher path, and units staged as admin files before the layout shipped
/// them as vendor units with presets. Each is removed so no second start
/// path or shadowing unit survives.
const RETIRED: &[&str] = &["/usr/local/bin/windows-runtime", "/usr/local/bin/windows-notepad-smoke", "/usr/local/bin/windows-exec",
    "/usr/lib/binfmt.d/oxide-windows.conf", "/etc/oxide/windows-runtime.conf", "/var/lib/oxide/registry.db",
    "/etc/systemd/system/oxide-windows-registry.socket", "/etc/systemd/system/oxide-windows-registry.service",
    "/etc/systemd/system/oxide-windows-setup.service", "/etc/systemd/system/oxide-windows-profile@.service",
    "/etc/systemd/system/user@.service.d/50-oxide-windows-setup.conf", "/etc/systemd/system/user@.service.d/50-oxide-windows-profile.conf",
    "/etc/systemd/user/oxide-windows-registry.socket", "/etc/systemd/user/oxide-windows-registry.service",
    "/etc/systemd/user/oxide-windows-desktop.service"];

/// Stage the Windows system layout into the boot root image.
/// # C: O(cargo + Wine catalog files + debugfs writes)
pub(super) fn inject(root_img: &Path, arch: &str) -> Result<(), u8> {
    if arch != "x86_64" { eprintln!("xtask rootfs: Windows staging requires x86_64, got {arch}"); return Err(2); }
    // The Windows runtime is installed by the image compose from the
    // `oxide-wine` package this tree builds; staging copies no Windows module
    // from the build host.
    let wine = catalog::verify(root_img)?;
    let catalog_dir = dump_catalog(root_img)?;
    let owned = apps::system_folder_modules(apps::MANIFEST, &apps::cache())?;
    let layout = runtime::build(&catalog_dir, &owned)?;
    verify_elf_dependencies(root_img, &layout.binaries)?;
    for retired in RETIRED { let _ = dbg(root_img, &format!("rm {retired}")); }
    write_tree(root_img, &layout.tree)?;
    system32::verify(root_img, &layout.system32)?;
    // What the presets enable on a package install, applied here: the image has no package manager run.
    for (link, unit) in runtime::enablement_links() {
        if let Some((dir, _)) = link.rsplit_once('/') { dbg_ignore(root_img, &format!("mkdir {dir}")); }
        let _ = dbg(root_img, &format!("rm {link}"));
        dbg(root_img, &format!("symlink {link} {unit}"))?;
    }
    let _ = fs::remove_dir_all(&catalog_dir);
    // The runtime's icons are in the image theme; the cache is rebuilt over them with the applications'.
    let mut theme = icons::Theme::load(root_img)?;
    theme.adopt(&layout.icons);
    // Third-party programs install on the C drive after the system folder;
    // each listed program's entry is staged only once its install is verified.
    let installed = apps::stage(root_img, &mut theme)?;
    app_config::stage(root_img)?;
    let tests = programs::stage(root_img, &mut theme)?;
    theme.commit(root_img)?;
    for (desktop, name) in installed.desktops.iter().chain(&tests.desktops) { stage_file(root_img, desktop, &format!("{}/{name}", entries::DESKTOP_DIR), "application desktop entry", "0100644")?; }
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
    desktop_db::refresh(root_img, entries::DESKTOP_DIR, entries::PE_HANDLER_FILE)?;
    payload::verify(root_img, &wine.version, &wine.profile)?;
    eprintln!("xtask rootfs: staged Windows system layout wine={} profile={} build={} PE_DLLS={} UNIXLIBS={} SYSTEM32={} root={}", wine.version, wine.profile, wine.build_id, wine.modules, wine.unixlibs, layout.system32.len(), root_img.display());
    Ok(())
}

/// The image's runtime catalog, read out to host scratch. # C: O(catalog bytes)
fn dump_catalog(image: &Path) -> Result<PathBuf, u8> {
    let host = PathBuf::from(format!("target/smoke/windows-catalog-{}", std::process::id()));
    let _ = fs::remove_dir_all(&host);
    fs::create_dir_all(&host).map_err(|_| 1u8)?;
    let status = std::process::Command::new("debugfs").args(["-R", &format!("rdump {WINDOWS_DIR} {}", host.display())]).arg(image)
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    let dumped = host.join(Path::new(WINDOWS_DIR).file_name().ok_or(2u8)?);
    if !matches!(status, Ok(status) if status.success()) || !dumped.is_dir() { eprintln!("xtask rootfs: could not read {WINDOWS_DIR} out of {}", image.display()); return Err(2); }
    Ok(dumped)
}

fn write_tree(image: &Path, tree: &tree::Tree) -> Result<(), u8> {
    let script = write_smoke("windows-runtime.debugfs", &tree.script())?;
    let status = std::process::Command::new("debugfs").arg("-w").arg("-f").arg(&script).arg(image)
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    if matches!(status, Ok(status) if status.success()) { Ok(()) } else { eprintln!("xtask rootfs: debugfs write of the Windows runtime failed"); Err(2) }
}

fn require_file(path: &Path, label: &str) -> Result<(), u8> { if path.is_file() && fs::metadata(path).map(|m| m.len() > 0).unwrap_or(false) { Ok(()) } else { eprintln!("xtask rootfs: {label} missing or empty at {}", path.display()); Err(2) } }
fn stage_file(image: &Path, source: &Path, destination: &str, label: &str, mode: &str) -> Result<(), u8> { require_file(source, label)?; let _ = dbg(image, &format!("rm {destination}")); dbg(image, &format!("write {} {destination}", source.display()))?; dbg(image, &format!("sif {destination} mode {mode}")) }
fn mkdir(image: &Path, path: &str) -> Result<(), u8> {
    // debugfs returns success for `stat` even when it prints "File not found",
    // so a stat-first existence test silently skipped every missing parent.
    // mkdir is idempotent for this staging boundary: tolerate EEXIST.
    dbg_ignore(image, &format!("mkdir {path}"));
    Ok(())
}

fn verify_elf_dependencies(image: &Path, roots: &[PathBuf]) -> Result<(), u8> {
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

fn write_smoke(name: &str, text: &str) -> Result<PathBuf, u8> {
    let path = PathBuf::from("target/smoke").join(name);
    fs::create_dir_all("target/smoke").map_err(|_| 1u8)?;
    fs::write(&path, text).map_err(|_| 1u8)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The retired start path and the admin-directory units an earlier
    /// staging wrote are removed from a reused image, and nothing staged
    /// registers a binfmt rule.
    #[test]
    fn staging_removes_retired_files_and_registers_no_binfmt_rule() {
        for path in ["/usr/local/bin/windows-runtime", "/usr/local/bin/windows-notepad-smoke", "/usr/local/bin/windows-exec", "/usr/lib/binfmt.d/oxide-windows.conf",
            "/etc/systemd/system/oxide-windows-setup.service", "/etc/systemd/user/oxide-windows-desktop.service"] {
            assert!(RETIRED.contains(&path), "{path}");
        }
        assert!(!RETIRED.contains(&entries::DEFAULT_LIST), "the default list is the runtime's own file now");
        for source in [include_str!("windows_notepad.rs"), include_str!("windows_notepad/runtime.rs")] {
            let source = source.split("#[cfg(test)]").next().unwrap();
            assert!(!source.contains("binfmt_misc register") && !source.contains("--launch"));
        }
    }

    /// Nothing in staging may read a Wine the build host installed.
    #[test]
    fn staging_reads_no_host_wine_path_and_takes_no_wine_path_from_the_environment() {
        for source in [include_str!("windows_notepad.rs"), include_str!("windows_notepad/runtime.rs"), include_str!("windows_notepad/export.rs")] {
            let source = source.split("#[cfg(test)]").next().unwrap();
            for host in ["/usr/share/wine", "OXIDE_WINE_RUNTIME_ROOT", "OXIDE_WINE_NTDLL", "OXIDE_WINE_WIN32U", "OXIDE_WINE_NLS"] {
                assert!(!source.contains(host), "staging must not name {host}");
            }
            assert!(!source.contains("var_os(\"OXIDE_WINE"), "no Wine path may enter through the environment");
        }
    }
}

#[cfg(test)]
#[path = "windows_notepad/tests/icon_fixture.rs"]
mod icon_fixture;
