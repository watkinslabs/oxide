//! In-tree 64-bit Windows test programs: each built from its C source by its
//! mingw-w64 build script and installed like a listed application (`apps.rs`):
//! root-owned under its `C:\Program Files` directory, one desktop entry that
//! runs the program's own file. No mingw-w64 compiler skips every program, as
//! an absent archive skips its application.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::apps::{desktop_entry, drive_path, install_script, is_regular, App, Entry, Staged, DESKTOP_SUFFIX};
use super::icons::Theme;

/// Compiler the build scripts invoke.
const COMPILER: &str = "x86_64-w64-mingw32-gcc";

/// `(id, desktop name, build script, program, install dir, categories)`.
pub(super) const PROGRAMS: &[(&str, &str, &str, &str, &str, &str)] = &[
    // Direct3D 12 through the system folder's vkd3d-proton (device) and DXVK (swapchain).
    ("d3d12clear", "Oxide D3D12 Test", "userspace/probes/windows-vulkan/pe/build-d3d12.sh", "d3d12clear.exe", r"C:\Program Files\Oxide D3D12 Test", "Game;Graphics;"),
];

/// The application record one program installs as. # C: O(1)
pub(super) fn app(id: &str, name: &str, program: &str, install: &str, categories: &str) -> App {
    App { id: id.into(), name: name.into(), version: env!("CARGO_PKG_VERSION").into(), license: "MIT".into(), url: String::new(), archive: String::new(),
        sha256: String::new(), install: install.into(), omit: Vec::new(), root: None, load_order: None,
        entries: vec![Entry { name: name.into(), program: program.into(), categories: categories.into(), args: Vec::new() }] }
}

/// Build and install every program; return their desktop entries.
/// # C: O(compiles + debugfs writes)
pub(super) fn stage(image: &Path, theme: &mut Theme) -> Result<Staged, u8> {
    if Command::new(COMPILER).arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_err() {
        eprintln!("xtask rootfs: Windows test programs skipped: {COMPILER} absent");
        return Ok(Staged::default());
    }
    stage_from(image, PROGRAMS, Path::new("."), theme)
}

/// Build each program with its script (relative to `repo`) and install it;
/// its entry names its icon, written into `theme`, when the program carries one.
pub(super) fn stage_from(image: &Path, programs: &[(&str, &str, &str, &str, &str, &str)], repo: &Path, theme: &mut Theme) -> Result<Staged, u8> {
    let mut staged = Staged::default();
    for &(id, name, script, program, install, categories) in programs {
        let tree = PathBuf::from(format!("target/smoke/windows-programs/{id}"));
        let _ = fs::remove_dir_all(&tree);
        fs::create_dir_all(&tree).map_err(|_| 1u8)?;
        let built = Command::new("bash").arg(repo.join(script)).arg(tree.join(program)).status();
        // In-tree source that fails to build is a broken tree, not an absent input.
        if !matches!(built, Ok(status) if status.success()) || !tree.join(program).is_file() { eprintln!("xtask rootfs: Windows test program {name} failed to build ({script})"); return Err(2); }
        let app = app(id, name, program, install, categories);
        let directory = drive_path(install).ok_or(2u8)?;
        let request = PathBuf::from(format!("target/smoke/windows-programs/{id}.debugfs"));
        fs::write(&request, install_script(&directory, &tree, &[], &[program.to_string()], &[])).map_err(|_| 1u8)?;
        let status = Command::new("debugfs").arg("-w").arg("-f").arg(&request).arg(image).stdout(Stdio::null()).stderr(Stdio::null()).status();
        let file = format!("{directory}/{program}");
        if !matches!(status, Ok(status) if status.success()) || !is_regular(image, &file) { eprintln!("xtask rootfs: Windows test program {file} missing after install"); return Err(2); }
        let (entry, text) = desktop_entry(&app, &app.entries[0]);
        let pe = fs::read(tree.join(program)).map_err(|_| 1u8)?;
        let text = theme.entry_icon(&text, entry.trim_end_matches(DESKTOP_SUFFIX), &pe)?;
        let path = PathBuf::from("target/smoke").join(&entry);
        fs::write(&path, text).map_err(|_| 1u8)?;
        staged.desktops.push((path, entry));
        eprintln!("xtask rootfs: installed Windows test program {name} at {install}");
    }
    Ok(staged)
}

#[cfg(test)]
#[path = "programs_tests.rs"]
mod tests;
