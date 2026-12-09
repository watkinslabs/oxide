//! Third-party application install (`apps.manifest`): each listed archive,
//! verified by sha256 from the host cache, extracted and written root-owned
//! under its `C:\Program Files` directory on the DOS drive, plus one desktop
//! entry per listed program. An archive absent from the cache skips that
//! application, so builds without the cache stage exactly what they did before.
//! An `omit` row names an archive file the application's own installer does
//! not place, so the result is the installed layout, not the portable one.
//! A `root` row names the archive directory whose contents are the installed
//! tree, for archives that carry one build per architecture.
//! An `override` row gives the load order of every module the application
//! installs into the system folder, as a compatibility layer's own installer
//! records it in the account `DllOverrides` (`31p§3`); staging lists them in
//! the image for machine setup.
//! An `entry` row may end with the program's arguments, as an installer's
//! shortcut carries them (a game engine naming the game data it runs).
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::icons::Theme;
const DOS_ROOT: &str = winlayout::DOS_ROOT;

pub(super) const MANIFEST: &str = include_str!("apps.manifest");
const CACHE_ENV: &str = "OXIDE_WINDOWS_APPS_CACHE";
const DEFAULT_CACHE: &str = "../windows-apps";
const DIR_MODE: &str = "040755";
const FILE_MODE: &str = "0100644";
/// An image the exec door runs carries the execute bit (`31e§1`).
const EXE_MODE: &str = "0100755";
const APP_FIELDS: usize = 9;
const ENTRY_FIELDS: usize = 5;
/// An `entry` row with the trailing arguments field.
const ENTRY_ARGS_FIELDS: usize = 6;
const OMIT_FIELDS: usize = 3;
const ROOT_FIELDS: usize = 3;
const OVERRIDE_FIELDS: usize = 3;
/// Module file suffix an `override` row applies to.
const MODULE_SUFFIX: &str = ".dll";
/// Archive suffixes a gzip-compressed tar carries; 7z unpacks only the outer gzip layer.
const TAR_GZ_SUFFIXES: [&str; 2] = [".tar.gz", ".tgz"];
/// Archive suffix a zstd-compressed tar carries (vkd3d-proton releases).
const TAR_ZST_SUFFIX: &str = ".tar.zst";
/// Desktop entry file suffix; the rest of the file name is the entry's icon name.
pub(super) const DESKTOP_SUFFIX: &str = ".desktop";

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Entry { pub name: String, pub program: String, pub categories: String, pub args: Vec<String> }
#[derive(Debug, Clone, PartialEq)]
pub(super) struct App { pub id: String, pub name: String, pub version: String, pub license: String, pub url: String, pub archive: String, pub sha256: String, pub install: String, pub entries: Vec<Entry>, pub omit: Vec<String>, pub root: Option<String>, pub load_order: Option<String> }

/// What staging installed: desktop entries `(host file, entry name)` and
/// `module=order` load-order lines.
#[derive(Debug, Default, PartialEq)]
pub(super) struct Staged { pub desktops: Vec<(PathBuf, String)>, pub overrides: Vec<String> }

/// A load order value: one or two `n…`/`b…` tokens separated by `,`. # C: O(value)
fn load_order(text: &str) -> bool {
    let tokens: Vec<&str> = text.split(',').collect();
    tokens.len() <= 2 && tokens.iter().all(|token| token.chars().all(|c| c.is_ascii_alphabetic()) && matches!(token.as_bytes().first(), Some(b'n' | b'b')))
}

/// Characters a desktop-entry quoted argument or a debugfs quoted path cannot carry verbatim.
fn unquotable(text: &str) -> bool { text.chars().any(|c| matches!(c, '"' | '`' | '$' | '\n' | '\r' | '|')) }

/// Arguments of an `entry` row: single-space separated tokens of characters a
/// desktop-entry `Exec` key carries unquoted (no reserved character, no field code).
fn exec_args(text: &str) -> Option<Vec<String>> {
    let plain = |token: &str| !token.is_empty() && token.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '=' | ':' | ',' | '/' | '-'));
    let args: Vec<String> = text.split(' ').map(str::to_string).collect();
    args.iter().all(|token| plain(token)).then_some(args)
}

/// A non-empty relative archive path without `.`/`..` components or separators a row cannot carry.
fn relative_path(path: &str) -> bool {
    !path.is_empty() && !unquotable(path) && !path.contains('\\') && !path.split('/').any(|part| part.is_empty() || part == "." || part == "..")
}

/// Parse the manifest: `app` rows, then `entry`, `omit` and `root` rows naming an earlier app.
/// # C: O(manifest bytes)
pub(super) fn parse(text: &str) -> Result<Vec<App>, String> {
    let mut apps: Vec<App> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') { continue; }
        let fields: Vec<&str> = line.split('|').collect();
        let at = |what: &str| format!("manifest line {}: {what}", index + 1);
        match fields[0] {
            "app" if fields.len() == APP_FIELDS => {
                let [_, id, name, version, license, url, archive, sha256, install] = fields[..] else { unreachable!() };
                if apps.iter().any(|app| app.id == id) { return Err(at("duplicate app id")); }
                if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) { return Err(at("sha256 is not 64 lowercase hex digits")); }
                if !url.starts_with("https://") { return Err(at("official url must be https")); }
                if archive.contains('/') || archive.is_empty() { return Err(at("archive is a bare file name")); }
                if drive_path(install).is_none() || unquotable(install) { return Err(at("install dir is not a quotable drive path")); }
                apps.push(App { id: id.into(), name: name.into(), version: version.into(), license: license.into(), url: url.into(), archive: archive.into(), sha256: sha256.into(), install: install.into(), entries: Vec::new(), omit: Vec::new(), root: None, load_order: None });
            }
            "entry" if fields.len() == ENTRY_FIELDS || fields.len() == ENTRY_ARGS_FIELDS => {
                let (id, name, program, categories) = (fields[1], fields[2], fields[3], fields[4]);
                let Some(args) = fields.get(5).map_or(Some(Vec::new()), |text| exec_args(text)) else { return Err(at("arguments are single-space separated plain tokens")); };
                if program.contains(['\\', '/']) || program.is_empty() || unquotable(program) || unquotable(name) { return Err(at("program is a bare quotable file name")); }
                if !categories.ends_with(';') { return Err(at("categories end with ';'")); }
                let Some(app) = apps.iter_mut().find(|app| app.id == id) else { return Err(at("entry names no earlier app")) };
                app.entries.push(Entry { name: name.into(), program: program.into(), categories: categories.into(), args });
            }
            "omit" if fields.len() == OMIT_FIELDS => {
                let [_, id, path] = fields[..] else { unreachable!() };
                if !relative_path(path) { return Err(at("omitted path is a relative archive path")); }
                let Some(app) = apps.iter_mut().find(|app| app.id == id) else { return Err(at("omit names no earlier app")) };
                if app.omit.iter().any(|known| known == path) { return Err(at("duplicate omitted path")); }
                app.omit.push(path.into());
            }
            "root" if fields.len() == ROOT_FIELDS => {
                let [_, id, path] = fields[..] else { unreachable!() };
                if !relative_path(path) { return Err(at("root is a relative archive directory")); }
                let Some(app) = apps.iter_mut().find(|app| app.id == id) else { return Err(at("root names no earlier app")) };
                if app.root.is_some() { return Err(at("duplicate root")); }
                app.root = Some(path.into());
            }
            "override" if fields.len() == OVERRIDE_FIELDS => {
                let [_, id, order] = fields[..] else { unreachable!() };
                if !load_order(order) { return Err(at("override is a load order of n/b tokens")); }
                let Some(app) = apps.iter_mut().find(|app| app.id == id) else { return Err(at("override names no earlier app")) };
                if !format!("{}\\", app.install).eq_ignore_ascii_case(winlayout::SYSTEM32_DOS_PREFIX) { return Err(at("override names an app outside the system folder")); }
                if app.load_order.is_some() { return Err(at("duplicate override")); }
                app.load_order = Some(order.into());
            }
            _ => return Err(at("row is neither a complete app, entry, omit, root nor override")),
        }
    }
    Ok(apps)
}

/// `module=order` lines for an app's installed top-level modules, sorted. # C: O(files)
pub(super) fn override_lines(order: &str, files: &[String]) -> Vec<String> {
    let mut lines: Vec<String> = files.iter().filter(|file| !file.contains('/') && file.len() > MODULE_SUFFIX.len() && file[file.len() - MODULE_SUFFIX.len()..].eq_ignore_ascii_case(MODULE_SUFFIX))
        .map(|file| format!("{}={order}", file[..file.len() - MODULE_SUFFIX.len()].to_ascii_lowercase())).collect();
    lines.sort();
    lines
}

/// Image path of a Windows drive path: the drive letter directory under the
/// DOS root, then the remaining components. # C: O(path)
pub(super) fn drive_path(windows: &str) -> Option<String> {
    let mut chars = windows.chars();
    let letter = chars.next().filter(char::is_ascii_alphabetic)?;
    let rest = windows.get(1..)?.strip_prefix(":\\")?;
    if rest.split('\\').any(|part| part.is_empty() || part == "." || part == "..") { return None; }
    Some(format!("{DOS_ROOT}/{}/{}", letter.to_ascii_lowercase(), rest.replace('\\', "/")))
}

/// `(file name, text)` of one program's desktop entry. A quoted Exec argument
/// carries each literal backslash as four (string escape, then quoting).
/// Row arguments follow the program unquoted (`exec_args` admits no reserved character).
/// `Path` starts the program in its install directory, the working directory
/// an installer's shortcut names; the NT process begins there on its drive.
/// # C: O(path)
pub(super) fn desktop_entry(app: &App, entry: &Entry) -> (String, String) {
    let stem = entry.program.rsplit_once('.').map_or(entry.program.as_str(), |(stem, _)| stem).to_ascii_lowercase();
    let file = format!("oxide-{}-{}{DESKTOP_SUFFIX}", app.id, stem.replace(|c: char| !c.is_ascii_alphanumeric(), "-"));
    let directory = drive_path(&app.install).unwrap_or_default();
    // The entry runs the program's own file: a PE is a native executable.
    let args: String = entry.args.iter().map(|arg| format!(" {arg}")).collect();
    let text = format!("[Desktop Entry]\nType=Application\nName={}\nComment=Run {} {} on the Oxide NT kernel\nExec=\"{directory}/{}\"{args}\nPath={directory}\nTerminal=false\nCategories={}\n",
        entry.name, app.name, app.version, entry.program, entry.categories);
    (file, text)
}

/// debugfs request file creating `install`'s parents and tree root-owned
/// from the extracted `source`. `dirs`/`files` are relative, parents first;
/// each `omit` path is removed so restaging an earlier layout converges.
/// # C: O(dirs + files + omit)
pub(super) fn install_script(install: &str, source: &Path, dirs: &[String], files: &[String], omit: &[String]) -> String {
    let mut out = String::new();
    let mut parent = String::new();
    let owned = |out: &mut String, path: &str, mode: &str| { for (field, value) in [("mode", mode), ("uid", "0"), ("gid", "0")] { out.push_str(&format!("sif \"{path}\" {field} {value}\n")); } };
    for part in install.trim_start_matches('/').split('/') {
        parent = format!("{parent}/{part}");
        out.push_str(&format!("mkdir \"{parent}\"\n"));
    }
    // The system folder an app installs into keeps the machine tree's own
    // owner and administrators grant (`31x§2`, `system32` staging).
    if install != super::system32::SYSTEM32 { owned(&mut out, install, DIR_MODE); }
    for dir in dirs { let path = format!("{install}/{dir}"); out.push_str(&format!("mkdir \"{path}\"\n")); owned(&mut out, &path, DIR_MODE); }
    for file in omit { out.push_str(&format!("rm \"{install}/{file}\"\n")); }
    for file in files {
        let path = format!("{install}/{file}");
        out.push_str(&format!("rm \"{path}\"\nwrite \"{}\" \"{path}\"\n", source.join(file).display()));
        let executable = file.len() > 4 && file[file.len() - 4..].eq_ignore_ascii_case(".exe");
        owned(&mut out, &path, if executable { EXE_MODE } else { FILE_MODE });
    }
    out
}

/// Relative directories (parents first) and files of an extracted tree.
fn walk(root: &Path) -> Result<(Vec<String>, Vec<String>), String> {
    let (mut dirs, mut files) = (Vec::new(), Vec::new());
    let mut pending = vec![PathBuf::new()];
    while let Some(rel) = pending.pop() {
        let mut children: Vec<_> = fs::read_dir(root.join(&rel)).map_err(|e| e.to_string())?.filter_map(Result::ok).collect();
        children.sort_by_key(|entry| entry.file_name());
        for child in children {
            let path = rel.join(child.file_name());
            let text = path.to_str().filter(|text| !unquotable(text)).ok_or_else(|| format!("unquotable name {}", path.display()))?.to_string();
            let kind = child.file_type().map_err(|e| e.to_string())?;
            if kind.is_dir() { dirs.push(text); pending.push(path); } else if kind.is_file() { files.push(text); } else { return Err(format!("{text} is neither file nor directory")); }
        }
    }
    dirs.sort_by_key(|dir| dir.matches('/').count());
    Ok((dirs, files))
}

/// Command extracting `archive` into `out`: tar for a gzip- or zstd-compressed tar, 7z otherwise.
/// # C: O(1)
pub(super) fn extract_command(archive: &Path, out: &Path) -> Command {
    let name = archive.file_name().map(|name| name.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let tar: Option<&[&str]> = if TAR_GZ_SUFFIXES.iter().any(|suffix| name.ends_with(suffix)) { Some(&["-xzf"]) } else if name.ends_with(TAR_ZST_SUFFIX) { Some(&["--zstd", "-xf"]) } else { None };
    if let Some(mode) = tar {
        let mut command = Command::new("tar");
        command.args(mode).arg(archive).arg("-C").arg(out);
        return command;
    }
    let mut command = Command::new("7z");
    command.arg("x").arg("-y").arg(format!("-o{}", out.display())).arg(archive);
    command
}

fn sha256(path: &Path) -> Option<String> {
    let output = Command::new("sha256sum").arg(path).output().ok().filter(|output| output.status.success())?;
    String::from_utf8_lossy(&output.stdout).split_whitespace().next().map(str::to_string)
}

/// Install every cached application and return its desktop entries.
/// # C: O(archive bytes + debugfs writes)
pub(super) fn stage(image: &Path, theme: &mut Theme) -> Result<Staged, u8> {
    stage_from(image, MANIFEST, &cache(), theme)
}

/// Each entry names its program's icon, written into `theme`, when the program carries one.
pub(super) fn stage_from(image: &Path, manifest: &str, cache: &Path, theme: &mut Theme) -> Result<Staged, u8> {
    let apps = parse(manifest).map_err(|error| { eprintln!("xtask rootfs: Windows apps {error}"); 2u8 })?;
    let mut staged = Staged::default();
    for app in &apps {
        let archive = cache.join(format!("{}-{}", app.id, app.version)).join(&app.archive);
        if !archive.is_file() { eprintln!("xtask rootfs: Windows app {} {} skipped: {} absent (fetch {})", app.name, app.version, archive.display(), app.url); continue; }
        if sha256(&archive).as_deref() != Some(app.sha256.as_str()) { eprintln!("xtask rootfs: Windows app {} archive {} fails its manifest sha256", app.name, archive.display()); return Err(2); }
        let host = PathBuf::from(format!("target/smoke/windows-apps/{}", app.id));
        let _ = fs::remove_dir_all(&host);
        fs::create_dir_all(&host).map_err(|_| 1u8)?;
        let extracted = extract_command(&fs::canonicalize(&archive).map_err(|_| 1u8)?, &host).stdout(std::process::Stdio::null()).status();
        if !matches!(extracted, Ok(status) if status.success()) { eprintln!("xtask rootfs: Windows app {} skipped: could not extract {}", app.name, archive.display()); continue; }
        // A stale root row is an error: the archive no longer has the directory it names.
        let tree = app.root.as_ref().map_or_else(|| host.clone(), |root| host.join(root));
        if !tree.is_dir() { eprintln!("xtask rootfs: Windows app {} root {} absent from its archive", app.name, app.root.as_deref().unwrap_or("")); return Err(2); }
        let (dirs, mut files) = walk(&tree).map_err(|error| { eprintln!("xtask rootfs: Windows app {} {error}", app.name); 2u8 })?;
        // A stale omit row is an error: the archive no longer has the shape it describes.
        if let Some(missing) = app.omit.iter().find(|path| !files.contains(path)) { eprintln!("xtask rootfs: Windows app {} omits {missing}, absent from its archive", app.name); return Err(2); }
        files.retain(|file| !app.omit.contains(file));
        let install = drive_path(&app.install).ok_or(2u8)?;
        let script = PathBuf::from(format!("target/smoke/windows-apps/{}.debugfs", app.id));
        fs::write(&script, install_script(&install, &tree, &dirs, &files, &app.omit)).map_err(|_| 1u8)?;
        let status = Command::new("debugfs").arg("-w").arg("-f").arg(&script).arg(image).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
        if !matches!(status, Ok(status) if status.success()) { eprintln!("xtask rootfs: debugfs install of {} failed", app.name); return Err(2); }
        for entry in &app.entries {
            let program = format!("{install}/{}", entry.program);
            if !is_regular(image, &program) { eprintln!("xtask rootfs: Windows app {} program {program} missing after install", app.name); return Err(2); }
            let (name, text) = desktop_entry(app, entry);
            let pe = fs::read(tree.join(&entry.program)).map_err(|_| 1u8)?;
            let text = theme.entry_icon(&text, name.trim_end_matches(DESKTOP_SUFFIX), &pe)?;
            let path = PathBuf::from("target/smoke").join(&name);
            fs::write(&path, text).map_err(|_| 1u8)?;
            staged.desktops.push((path, name));
        }
        if let Some(order) = &app.load_order { staged.overrides.extend(override_lines(order, &files)); }
        eprintln!("xtask rootfs: installed Windows app {} {} ({}) files={} at {}", app.name, app.version, app.license, files.len(), app.install);
    }
    Ok(staged)
}

/// Drive directories applications and the in-tree test programs install
/// into, the system folder excepted: their files are theirs. # C: O(manifest)
pub(super) fn install_dirs(manifest: &str) -> Result<Vec<String>, String> {
    let mut dirs: Vec<String> = parse(manifest)?.iter().map(|app| app.install.as_str())
        .chain(super::programs::PROGRAMS.iter().map(|program| program.4))
        .filter_map(drive_path).filter(|dir| dir != super::system32::SYSTEM32).collect();
    dirs.sort();
    dirs.dedup();
    Ok(dirs)
}

/// The host application cache. # C: O(1)
pub(super) fn cache() -> PathBuf { std::env::var_os(CACHE_ENV).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(DEFAULT_CACHE)) }

/// Top-level files each cached application installing into the system
/// folder places there: those are its files, not runtime copies.
/// # C: O(archive bytes)
pub(super) fn system_folder_modules(manifest: &str, cache: &Path) -> Result<Vec<String>, u8> {
    let apps = parse(manifest).map_err(|error| { eprintln!("xtask rootfs: Windows apps {error}"); 2u8 })?;
    let mut owned = Vec::new();
    for app in apps.iter().filter(|app| drive_path(&app.install).as_deref() == Some(super::system32::SYSTEM32)) {
        let archive = cache.join(format!("{}-{}", app.id, app.version)).join(&app.archive);
        if !archive.is_file() { continue; }
        if sha256(&archive).as_deref() != Some(app.sha256.as_str()) { eprintln!("xtask rootfs: Windows app {} archive {} fails its manifest sha256", app.name, archive.display()); return Err(2); }
        let host = PathBuf::from(format!("target/smoke/windows-apps-owned/{}", app.id));
        let _ = fs::remove_dir_all(&host);
        fs::create_dir_all(&host).map_err(|_| 1u8)?;
        let extracted = extract_command(&fs::canonicalize(&archive).map_err(|_| 1u8)?, &host).stdout(std::process::Stdio::null()).status();
        if !matches!(extracted, Ok(status) if status.success()) { eprintln!("xtask rootfs: could not extract {}", archive.display()); return Err(2); }
        let tree = app.root.as_ref().map_or_else(|| host.clone(), |root| host.join(root));
        let (_, files) = walk(&tree).map_err(|error| { eprintln!("xtask rootfs: Windows app {} {error}", app.name); 2u8 })?;
        owned.extend(files.into_iter().filter(|file| !file.contains('/') && !app.omit.contains(file)));
        let _ = fs::remove_dir_all(&host);
    }
    owned.sort();
    owned.dedup();
    Ok(owned)
}

pub(super) fn is_regular(image: &Path, path: &str) -> bool {
    Command::new("debugfs").arg("-R").arg(format!("stat \"{path}\"")).arg(image).output()
        .is_ok_and(|output| String::from_utf8_lossy(&output.stdout).contains("Type: regular"))
}

#[cfg(test)]
#[path = "apps_tests.rs"]
mod tests;
