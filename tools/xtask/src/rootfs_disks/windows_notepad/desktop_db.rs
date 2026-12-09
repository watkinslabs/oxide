//! The dev image's desktop database, what a package install's file trigger
//! rebuilds: after staging adds desktop entries, the MIME cache is rebuilt
//! from every entry in the directory. The default handler for the Windows
//! executable type is the runtime's shipped default list (`entries.rs`).
use std::fs;
use std::path::Path;
use std::process::Command;

/// The cache the desktop library reads registered handlers from.
pub(super) const MIME_CACHE: &str = "mimeinfo.cache";
/// Host scratch the directory is copied to and rebuilt in.
const WORK_DIR: &str = "target/smoke/desktop-db";

/// Rebuild the image's database for `dir` (absolute, in the image), which
/// must already hold `entry`. # C: O(entries in dir)
pub(super) fn refresh(image: &Path, dir: &str, entry: &str) -> Result<(), u8> {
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
    regenerate(&local)?;
    super::stage_file(image, &local.join(MIME_CACHE), &format!("{dir}/{MIME_CACHE}"), "desktop database", "0100644")
}

/// Rebuild `dir`'s MIME cache. # C: O(entries in dir)
pub(super) fn regenerate(dir: &Path) -> Result<(), u8> {
    match Command::new("update-desktop-database").arg(dir).status() {
        Ok(status) if status.success() => Ok(()),
        _ => { eprintln!("xtask rootfs: update-desktop-database failed for {}", dir.display()); Err(2) }
    }
}

#[cfg(test)]
#[path = "desktop_db_tests.rs"]
mod tests;
