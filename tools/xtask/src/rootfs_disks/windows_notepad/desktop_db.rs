//! The image's desktop database, the one owner a package post-install step
//! would be: after staging adds desktop entries, the MIME cache is rebuilt
//! from every entry in the directory, and the Windows executable type
//! defaults to the entry that runs the file itself.

use std::fs;
use std::path::Path;
use std::process::Command;

/// The cache the desktop library reads registered handlers from.
pub(super) const MIME_CACHE: &str = "mimeinfo.cache";
/// Distribution default lists, the desktop-specific one first.
pub(super) const DEFAULT_LISTS: [&str; 2] = ["gnome-mimeapps.list", "mimeapps.list"];
const DEFAULT_SECTION: &str = "[Default Applications]";
/// Host scratch the directory is copied to and rebuilt in.
const WORK_DIR: &str = "target/smoke/desktop-db";

/// Rebuild the image's database for `dir` (absolute, in the image) and make
/// `entry` the default for `mime`. # C: O(entries in dir)
pub(super) fn refresh(image: &Path, dir: &str, mime: &str, entry: &str) -> Result<(), u8> {
    let work = Path::new(WORK_DIR);
    let _ = fs::remove_dir_all(work);
    fs::create_dir_all(work).map_err(|_| 1u8)?;
    // A read-only dump: ownership changes fail as an unprivileged host user
    // and are not needed; the file contents are.
    let _ = Command::new("debugfs").args(["-R", &format!("rdump {dir} {}", work.display())]).arg(image)
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    let name = Path::new(dir).file_name().ok_or(2u8)?;
    let local = work.join(name);
    if !local.join(entry).is_file() { eprintln!("xtask rootfs: {dir}/{entry} not staged before the desktop database refresh"); return Err(2); }
    regenerate(&local, mime, entry)?;
    for file in std::iter::once(MIME_CACHE).chain(DEFAULT_LISTS) {
        let source = local.join(file);
        if source.is_file() { super::stage_file(image, &source, &format!("{dir}/{file}"), "desktop database", "0100644")?; }
    }
    Ok(())
}

/// Rebuild `dir`'s MIME cache and set the default in each distribution list
/// present there. # C: O(entries in dir)
pub(super) fn regenerate(dir: &Path, mime: &str, entry: &str) -> Result<(), u8> {
    match Command::new("update-desktop-database").arg(dir).status() {
        Ok(status) if status.success() => {}
        _ => { eprintln!("xtask rootfs: update-desktop-database failed for {}", dir.display()); return Err(2); }
    }
    for list in DEFAULT_LISTS {
        let path = dir.join(list);
        let Ok(text) = fs::read_to_string(&path) else { continue };
        fs::write(&path, prefer_default(&text, mime, entry)).map_err(|_| 1u8)?;
    }
    Ok(())
}

/// `text` (a mimeapps list) with `entry` first in `mime`'s default list,
/// earlier defaults kept after it. # C: O(text)
pub(super) fn prefer_default(text: &str, mime: &str, entry: &str) -> String {
    let key = format!("{mime}=");
    let mut out = Vec::new();
    let (mut in_defaults, mut placed) = (false, false);
    for line in text.lines() {
        if line.starts_with('[') {
            if in_defaults && !placed { out.push(format!("{key}{entry};")); placed = true; }
            in_defaults = line.trim() == DEFAULT_SECTION;
        }
        if in_defaults && line.starts_with(&key) {
            let rest = line[key.len()..].split(';').filter(|e| !e.is_empty() && *e != entry).map(|e| format!("{e};")).collect::<String>();
            out.push(format!("{key}{entry};{rest}")); placed = true; continue;
        }
        out.push(line.to_string());
    }
    if !placed {
        if !in_defaults { out.push(DEFAULT_SECTION.to_string()); }
        out.push(format!("{key}{entry};"));
    }
    let mut joined = out.join("\n"); joined.push('\n'); joined
}

#[cfg(test)]
#[path = "desktop_db_tests.rs"]
mod tests;
