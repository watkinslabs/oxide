//! Machine `system32` staging (`31x§2`): a real root-owned directory holding a
//! copy of every runtime module, the tree the setup install's wildcard copy
//! leaves. The kernel lays out the runtime module for any runtime-marked file
//! there (`31p§3`), so a copy never shadows the runtime and the install can
//! rewrite it without reaching the runtime directory.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::catalog::{parse_listing, WINDOWS_DIR};

pub(super) const SYSTEM32: &str = winlayout::SYSTEM32;
/// The machine directory's administrators grant (`31x§2`): root-owned,
/// group `wheel`, group-writable, setgid and sticky, as machine setup leaves it.
const DIR_MODE: &str = "043775";
const DIR_GID: &str = "10";
const FILE_MODE: &str = "0100644";
/// An image the exec door runs carries the execute bit (`31e§1`).
const EXE_MODE: &str = "0100755";

/// Replace any `system32` link with the machine directory and copy each
/// runtime module into it. # C: O(runtime module bytes)
pub(super) fn stage(image: &Path) -> Result<usize, u8> {
    let host = PathBuf::from(format!("target/smoke/system32-{}", std::process::id()));
    let _ = fs::remove_dir_all(&host);
    fs::create_dir_all(&host).map_err(|_| 1u8)?;
    let result = stage_from(image, &host);
    let _ = fs::remove_dir_all(&host);
    result
}

fn stage_from(image: &Path, host: &Path) -> Result<usize, u8> {
    debugfs(image, false, &["-R", &format!("rdump {WINDOWS_DIR} {}", host.display())])?;
    let dumped = host.join(Path::new(WINDOWS_DIR).file_name().ok_or(2u8)?);
    let mut names: Vec<String> = fs::read_dir(&dumped).map_err(|_| 2u8)?.filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_type().map(|kind| kind.is_file()).unwrap_or(false))
        .filter_map(|entry| entry.file_name().into_string().ok()).collect();
    names.sort();
    if names.is_empty() { eprintln!("xtask rootfs: {WINDOWS_DIR} dumped no runtime modules"); return Err(2); }
    let script = host.join("system32.debugfs");
    fs::write(&script, command_script(&dumped, &names, is_directory(image))).map_err(|_| 1u8)?;
    debugfs(image, true, &["-f", script.to_str().ok_or(1u8)?])?;
    let listing = debugfs_output(image, &format!("ls -p {SYSTEM32}")).ok_or(2u8)?;
    let staged = parse_listing(&listing);
    if !is_directory(image) || names.iter().any(|name| !staged.contains(name)) {
        eprintln!("xtask rootfs: {SYSTEM32} is not a directory holding every runtime module");
        return Err(2);
    }
    Ok(names.len())
}

/// debugfs request file: drop a link (never a path through it: debugfs
/// follows an intermediate link, which would unlink runtime modules) or the
/// stale entries of an existing directory, create the root-owned directory,
/// then write each module root-owned. # C: O(names)
pub(super) fn command_script(source: &Path, names: &[String], existing_dir: bool) -> String {
    let mut out = String::new();
    if existing_dir { for name in names { out.push_str(&format!("rm {SYSTEM32}/{name}\n")); } }
    else { out.push_str(&format!("rm {SYSTEM32}\n")); }
    out.push_str(&format!("mkdir {SYSTEM32}\n"));
    for (field, value) in [("mode", DIR_MODE), ("uid", "0"), ("gid", DIR_GID)] { out.push_str(&format!("sif {SYSTEM32} {field} {value}\n")); }
    for name in names {
        let dest = format!("{SYSTEM32}/{name}");
        out.push_str(&format!("write {} {dest}\n", source.join(name).display()));
        for (field, value) in [("mode", file_mode(name)), ("uid", "0"), ("gid", "0")] { out.push_str(&format!("sif {dest} {field} {value}\n")); }
    }
    out
}

/// Mode of one staged module: executables run, libraries do not. # C: O(name)
pub(super) fn file_mode(name: &str) -> &'static str {
    if name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(".exe") { EXE_MODE } else { FILE_MODE }
}

fn is_directory(image: &Path) -> bool {
    debugfs_output(image, &format!("stat {SYSTEM32}")).is_some_and(|text| text.contains("Type: directory"))
}

fn debugfs(image: &Path, write: bool, args: &[&str]) -> Result<(), u8> {
    let mut command = Command::new("debugfs");
    if write { command.arg("-w"); }
    command.args(args).arg(image).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    match command.status() { Ok(status) if status.success() => Ok(()), _ => { eprintln!("xtask rootfs: debugfs {args:?} failed"); Err(2) } }
}

fn debugfs_output(image: &Path, request: &str) -> Option<String> {
    let output = Command::new("debugfs").args(["-R", request]).arg(image).output().ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn script_replaces_the_link_with_a_root_owned_directory_before_any_module() {
        let names = vec!["kernel32.dll".to_string(), "notepad.exe".to_string()];
        let script = command_script(Path::new("/tmp/dump"), &names, false);
        let lines: Vec<&str> = script.lines().collect();
        let at = |line: &str| lines.iter().position(|l| *l == line).unwrap_or_else(|| panic!("missing {line}"));
        assert!(at("rm /windows/c/windows/system32") < at("mkdir /windows/c/windows/system32"));
        assert!(at("mkdir /windows/c/windows/system32") < at("sif /windows/c/windows/system32 mode 043775"));
        assert!(script.contains("sif /windows/c/windows/system32 gid 10\n"), "the administrators group owns the folder");
        assert!(at("sif /windows/c/windows/system32 uid 0") < at("write /tmp/dump/kernel32.dll /windows/c/windows/system32/kernel32.dll"));
        for name in &names {
            let dest = format!("{SYSTEM32}/{name}");
            let write = at(&format!("write /tmp/dump/{name} {dest}"));
            let mode = if name.ends_with(".exe") { "mode 0100755" } else { "mode 0100644" };
            for field in [mode, "uid 0", "gid 0"] { assert!(at(&format!("sif {dest} {field}")) > write); }
        }
        assert!(!script.contains("symlink"), "system32 must never again be a link to the runtime directory");
        assert!(!script.contains("rm /windows/c/windows/system32/"), "a path through the old link reaches the runtime modules");
    }
    fn image_fixture(dir: &Path) -> PathBuf {
        let image = dir.join("root.img");
        fs::File::create(&image).unwrap().set_len(16 * 1024 * 1024).unwrap();
        assert!(Command::new("mkfs.ext4").args(["-q", "-F"]).arg(&image).status().unwrap().success());
        let script = dir.join("seed.debugfs");
        let module = dir.join("module.dll");
        fs::write(&module, b"MZ runtime module").unwrap();
        let mut seed = String::new();
        for path in ["/usr", "/usr/local", "/usr/local/lib", "/usr/local/lib/oxide", "/usr/local/lib/oxide/windows", WINDOWS_DIR, "/windows", "/windows/c", "/windows/c/windows"] { seed.push_str(&format!("mkdir {path}\n")); }
        for name in ["kernel32.dll", "notepad.exe"] { seed.push_str(&format!("write {} {WINDOWS_DIR}/{name}\n", module.display())); }
        seed.push_str(&format!("symlink {SYSTEM32} {WINDOWS_DIR}\n"));
        fs::write(&script, seed).unwrap();
        debugfs(&image, true, &["-f", script.to_str().unwrap()]).unwrap();
        image
    }

    #[test]
    fn staging_turns_the_link_into_a_root_owned_copy_and_leaves_the_runtime_intact() {
        let dir = std::env::temp_dir().join(format!("oxide-system32-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir); fs::create_dir_all(&dir).unwrap();
        let image = image_fixture(&dir);
        assert_eq!(stage(&image), Ok(2));
        let stat = debugfs_output(&image, &format!("stat {SYSTEM32}")).unwrap();
        assert!(stat.contains("Type: directory") && stat.contains("Mode:  03775"), "{stat}");
        assert!(stat.contains("User:     0   Group:    10"), "{stat}");
        let file = debugfs_output(&image, &format!("stat {SYSTEM32}/kernel32.dll")).unwrap();
        assert!(file.contains("Type: regular") && file.contains("User:     0   Group:     0"), "{file}");
        // The runtime directory still holds both modules: nothing reached it.
        let runtime = parse_listing(&debugfs_output(&image, &format!("ls -p {WINDOWS_DIR}")).unwrap());
        assert!(runtime.contains(&"kernel32.dll".to_string()) && runtime.contains(&"notepad.exe".to_string()), "{runtime:?}");
        // Staging again over the real directory replaces the copies in place.
        assert_eq!(stage(&image), Ok(2));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn restaging_an_existing_directory_replaces_each_module_and_keeps_the_directory() {
        let script = command_script(Path::new("/tmp/dump"), &["kernel32.dll".to_string()], true);
        assert!(script.contains("rm /windows/c/windows/system32/kernel32.dll\n"));
        assert!(!script.lines().any(|line| line == "rm /windows/c/windows/system32"));
    }
}
